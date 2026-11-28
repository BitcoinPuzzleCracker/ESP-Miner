#include <sys/time.h>
#include <limits.h>
#include <inttypes.h>

#include "global_state.h"
#include "esp_log.h"
#include "mining.h"
#include "miner_job.h"
#include "string.h"
#include "esp_timer.h"
#include "esp_random.h"

#include "asic.h"
#include "create_jobs_task.h"
#include "system.h"
#include "utils.h"

static const char *TAG = "create_jobs_task";

#define MIN_JOB_RUNTIME_MS 1000

/* ================================================================== *
 *  v9 - NORMAAL MINEN (EN_TEST_MODE = 0)
 *
 *  Deze versie heeft ALLEEN de productie-code actief.
 *  De test-modus blokken zijn volledig weggecompileerd door de
 *  preprocessor (#if 0 wordt niet meegenomen in de binary).
 *
 *  Verwachte boot-log:
 *    #   B I T A X E   v 9   (NORMAL MODE)
 *    #   EN_TEST_MODE = 0
 *    ASIC Job Interval: <ASIC-config> ms  (NIET 1000)
 *
 *  Verwachte runtime-log:
 *    Set chip version rolls 65535     (rolling AAN)
 *    ver: 2015E000 -> 2028A000 -> ... (versie verandert)
 *    GEEN "EN [ronde" regels
 *    GEEN "LOOP iter=" regels
 * ================================================================== */
#define EN_TEST_MODE              0

void create_jobs_task(void *pvParameters)
{
    GlobalState *GLOBAL_STATE = (GlobalState *)pvParameters;

    /* ============== BUILD MARKER v9 ============== */
    ESP_LOGE(TAG, "");
    ESP_LOGE(TAG, "###############################################");
    ESP_LOGE(TAG, "#                                             #");
    ESP_LOGE(TAG, "#         B I T A X E   v 9                   #");
    ESP_LOGE(TAG, "#         NORMAL MINING MODE                  #");
    ESP_LOGE(TAG, "#                                             #");
    ESP_LOGE(TAG, "#   Build: %s %s", __DATE__, __TIME__);
    ESP_LOGE(TAG, "#   EN_TEST_MODE          = %d", EN_TEST_MODE);
    ESP_LOGE(TAG, "#                                             #");
    ESP_LOGE(TAG, "###############################################");
    ESP_LOGE(TAG, "");
    /* =========================================== */

#if EN_TEST_MODE
#error "EN_TEST_MODE moet 0 zijn voor deze build!"
#endif

    job_scheduler_state_t sched = { .need_build = true };
    (void)sched;

    int initial_interval_ms = (int)ASIC_get_asic_job_frequency_ms(GLOBAL_STATE, BIP320_VERSION_ROLLING_MASK);
    ESP_LOGI(TAG, "ASIC Job Interval: %d ms", initial_interval_ms);
    ESP_LOGI(TAG, "ASIC Ready!");

    while (1) {
        uint32_t active_mask = (sched.current_work != NULL)
                               ? (sched.current_work_sent ? sched.current_work->version_mask : sched.current_version_mask)
                               : BIP320_VERSION_ROLLING_MASK;
        int job_interval_ms = (int)ASIC_get_asic_job_frequency_ms(GLOBAL_STATE, active_mask);

        uint64_t wait_start_us = esp_timer_get_time();
        TickType_t wait_ticks = compute_wait_ticks(GLOBAL_STATE, &sched, job_interval_ms, wait_start_us);
        uint32_t slot_notify = 0;
        BaseType_t notified = xTaskNotifyWait(0, ULONG_MAX, &slot_notify, wait_ticks);

        if (!GLOBAL_STATE->ASIC_initalized) {
            sched.current_version_mask = 0;
            sched.current_work_sent = false;
            sched.exhausted = false;
            sched.last_send_time_us = 0;
        }

        if (notified == pdTRUE) {
            if (slot_notify == CREATE_JOBS_NOTIFY_CLEAR_WORK) {
                ESP_LOGI(TAG, "Work Cleared");
                sched.current_work = NULL;
                sched.current_work_sent = false;
                sched.current_work_decoded = false;
                sched.exhausted = false;
                sched.last_send_time_us = 0;
                continue;
            }

            miner_job_t *new_work = POOL_resolve_notified_job(GLOBAL_STATE, slot_notify);
            if (!new_work) continue;

            bool asic_working = (sched.current_work != NULL) && (sched.last_send_time_us != 0);
            if (!asic_working) sched.last_send_time_us = 0;

            ESP_LOGI(TAG, "New Work Activated %s (type %d)", new_work->job_id, new_work->type);
            sched.current_work = new_work;
            GLOBAL_STATE->active_job_slot_idx = (uint8_t)(slot_notify % MINER_JOB_POOL_SIZE);
            sched.current_work_sent = false;
            sched.current_work_decoded = false;
            sched.sw_versions_rolled = 0;

            en_test_reset(&sched.en_test);
            sched.extranonce_2 = en_test_current(&sched.en_test);
            sched.need_build = true;
            sched.exhausted = false;

            if (!new_work->clean_jobs && asic_working && job_interval_ms > 0) {
                int throttle_ms = (job_interval_ms < MIN_JOB_RUNTIME_MS) ? job_interval_ms : MIN_JOB_RUNTIME_MS;
                int64_t elapsed_ms = (int64_t)((esp_timer_get_time() - sched.last_send_time_us) / 1000ULL);
                if (elapsed_ms < (int64_t)throttle_ms) continue;
            }
        } else {
            if (sched.current_work == NULL) {
                sched.current_work_sent = false;
                sched.current_work_decoded = false;
                sched.exhausted = false;
                sched.last_send_time_us = 0;
                continue;
            }
            if (sched.exhausted) continue;
        }

        if (!sched.current_work_sent && GLOBAL_STATE->ASIC_initalized) {
            if (sched.current_work->version_mask != sched.current_version_mask) {
                uint32_t hw_mask = sched.current_work->version_mask & GLOBAL_STATE->DEVICE_CONFIG.family.asic.hw_version_mask;
                ESP_LOGI(TAG, "Set chip version rolls %i", (int)(hw_mask >> 13));
                ASIC_set_version_mask(GLOBAL_STATE, sched.current_work->version_mask);
                sched.current_version_mask = sched.current_work->version_mask;
            }
        }

        bool built = false;
        if (sched.need_build) {
            if (mining_build_asic_job(sched.current_work, sched.extranonce_2,
                                      sched.current_work->version,
                                      &sched.active_asic_job)) {
                built = true;
                sched.need_build = false;
            } else {
                ESP_LOGE(TAG, "Failed to build ASIC job");
            }
        } else {
            built = true;
        }

        if (built) {
            send_asic_job(GLOBAL_STATE, sched.current_work, &sched.active_asic_job);
        }

        uint64_t cycle_done_us = esp_timer_get_time();
        sched.last_cycle_time_us = cycle_done_us;
        if (built && GLOBAL_STATE->ASIC_initalized) {
            sched.last_send_time_us = cycle_done_us;
        }

        if (!sched.current_work_decoded) {
            SYSTEM_decode_and_apply_coinbase(GLOBAL_STATE, sched.current_work);
            sched.current_work_decoded = true;
        }

        if (GLOBAL_STATE->ASIC_initalized) {
            sched.current_work_sent = true;
            advance_work_cursor(&sched,
                                GLOBAL_STATE->DEVICE_CONFIG.family.asic.hw_version_mask,
                                GLOBAL_STATE->DEVICE_CONFIG.family.asic.packet_midstates,
                                built);
        }
    }
}
