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

/* ------------------------------------------------------------------ *
 *  EXTRANONCE TEST MODE
 *  1 = test    (version rolling UIT, vaste 1 s interval, loop)
 *  0 = normaal (ongewijzigd gedrag)
 * ------------------------------------------------------------------ */
#define EN_TEST_MODE              1
#define EN_TEST_INTERVAL_MS       1000

#define EN_TEST_DIGITS_MIN         4
#define EN_TEST_DIGITS_MAX         16
#define EN_TEST_SAMPLES_PER_STAGE  1

typedef struct {
    uint8_t  digit_count;
    bool     left_aligned;
    uint64_t base_value;
    uint16_t samples_done;
    bool     initialized;
    bool     exhausted;
    uint32_t round;              /* nieuw: ronde-teller voor logging */
} en_test_state_t;

static uint64_t en_test_gen_random(uint8_t digits)
{
    uint64_t r = ((uint64_t)esp_random() << 32) | (uint64_t)esp_random();
    if (digits >= 16) return r;
    uint64_t mask = (UINT64_C(1) << (digits * 4)) - 1ULL;
    return r & mask;
}

static uint64_t en_test_place(uint64_t value, uint8_t digits, bool left)
{
    if (!left) return value;
    return value << ((16 - digits) * 4);
}

static uint64_t en_test_current(const en_test_state_t *t)
{
    return en_test_place(t->base_value, t->digit_count, t->left_aligned);
}

static void en_test_reset(en_test_state_t *t)
{
    t->digit_count  = EN_TEST_DIGITS_MIN;
    t->left_aligned = false;
    t->base_value   = en_test_gen_random(EN_TEST_DIGITS_MIN);
    t->samples_done = 0;
    t->initialized  = true;
    t->exhausted    = false;
    /* round laten staan: wordt opgehoogd bij herstart */
}

static void en_test_advance(en_test_state_t *t)
{
    if (!t->initialized || t->exhausted) return;

    /* 1) rechts -> links: zelfde base, hoge bits */
    if (!t->left_aligned) {
        if (t->digit_count >= 16) {
            t->samples_done++;
            if (t->samples_done < EN_TEST_SAMPLES_PER_STAGE) {
                t->base_value = en_test_gen_random(t->digit_count);
                return;
            }
            t->samples_done = 0;
            t->digit_count++;
            if (t->digit_count > EN_TEST_DIGITS_MAX) { t->exhausted = true; return; }
            t->base_value = en_test_gen_random(t->digit_count);
            return;
        }
        t->left_aligned = true;
        return;
    }

    /* 2) links -> volgende sample of volgende cijfer-lengte */
    t->samples_done++;
    t->left_aligned = false;

    if (t->samples_done < EN_TEST_SAMPLES_PER_STAGE) {
        t->base_value = en_test_gen_random(t->digit_count);
        return;
    }

    t->samples_done = 0;
    t->digit_count++;

    if (t->digit_count > EN_TEST_DIGITS_MAX) { t->exhausted = true; return; }
    t->base_value = en_test_gen_random(t->digit_count);
}
/* ------------------------------------------------------------------ */

typedef struct {
    asic_job_t active_asic_job;
    miner_job_t *current_work;
    uint64_t extranonce_2;
    uint32_t current_version_mask;
    uint32_t sw_versions_rolled;
    uint64_t last_send_time_us;
    uint64_t last_cycle_time_us;
    bool current_work_sent;
    bool current_work_decoded;
    bool need_build;
    bool exhausted;
    en_test_state_t en_test;
} job_scheduler_state_t;

static void send_asic_job(GlobalState *GLOBAL_STATE, const miner_job_t *miner_job,
                          const asic_job_t *job)
{
    if (!GLOBAL_STATE->ASIC_initalized) return;

    asic_job_t next_job = *job;
    next_job.ntime = miner_job->ntime;
    next_job.nbits = miner_job->nbits;
    memcpy(next_job.pool_target, miner_job->pool_target, sizeof(next_job.pool_target));

    ASIC_send_job(GLOBAL_STATE, &next_job);
}

static TickType_t compute_wait_ticks(const GlobalState *GLOBAL_STATE,
                                     const job_scheduler_state_t *sched,
                                     int job_interval_ms,
                                     uint64_t now_us)
{
    if (sched->current_work == NULL || sched->exhausted) {
        return portMAX_DELAY;
    }

    if (!GLOBAL_STATE->ASIC_initalized) {
        return pdMS_TO_TICKS(1000);
    }

    if (!sched->current_work_sent) {
        if (sched->last_send_time_us == 0 || job_interval_ms <= 0) {
            return 0;
        }
        int throttle_ms = (job_interval_ms < MIN_JOB_RUNTIME_MS) ? job_interval_ms : MIN_JOB_RUNTIME_MS;
        int64_t elapsed_ms = (int64_t)((now_us - sched->last_send_time_us) / 1000ULL);
        int64_t remaining_ms = (int64_t)throttle_ms - elapsed_ms;
        return (remaining_ms > 0) ? pdMS_TO_TICKS((uint32_t)remaining_ms) : 0;
    }

    if (job_interval_ms <= 0) {
        return 0;
    }
    int64_t elapsed_ms = (int64_t)((now_us - sched->last_cycle_time_us) / 1000ULL);
    int64_t remaining_ms = (int64_t)job_interval_ms - elapsed_ms;
    return (remaining_ms > 0) ? pdMS_TO_TICKS((uint32_t)remaining_ms) : 0;
}

static void advance_work_cursor(job_scheduler_state_t *sched,
                                uint32_t hw_version_mask,
                                uint8_t packet_midstates,
                                bool built)
{
#if EN_TEST_MODE
    (void)hw_version_mask;
    (void)packet_midstates;

    if (!built) return;

    en_test_advance(&sched->en_test);

    if (sched->en_test.exhausted) {
        /* LOOP-FIX: ronde klaar -> meteen opnieuw beginnen.
         * Zo loopt de volledige 4R->4L->...->16 sequentie elke ~25 s
         * door, ongeacht of de pool een nieuwe block stuurt.
         */
        sched->en_test.round++;
        ESP_LOGI(TAG, "EN test: ronde %u klaar -> HERSTART vanaf 4",
                 (unsigned)sched->en_test.round);
        en_test_reset(&sched->en_test);
        sched->extranonce_2 = en_test_current(&sched->en_test);
        sched->need_build   = true;
    } else {
        sched->extranonce_2 = en_test_current(&sched->en_test);
        sched->need_build   = true;
    }
#else
    uint32_t sw_mask = sched->current_work->version_mask & ~hw_version_mask;
    uint8_t step = (packet_midstates > 0) ? packet_midstates : 1;

    if (built && sw_mask != 0) {
        for (uint8_t i = 0; i < step; i++) {
            sched->active_asic_job.version = increment_bitmask(sched->active_asic_job.version, sw_mask);
        }
        sched->sw_versions_rolled += step;

        int pop = __builtin_popcount(sw_mask);
        uint64_t max_versions = UINT64_C(1) << pop;
        if ((uint64_t)sched->sw_versions_rolled < max_versions) {
            return;
        }
        sched->sw_versions_rolled = 0;
        sched->active_asic_job.version = sched->current_work->version;
    }

    if (miner_job_is_rollable(sched->current_work)) {
        en_test_advance(&sched->en_test);
        if (sched->en_test.exhausted) {
            sched->exhausted = true;
        } else {
            sched->extranonce_2 = en_test_current(&sched->en_test);
            sched->need_build   = true;
        }
    } else if (built) {
        sched->exhausted = true;
    }
#endif
}

void create_jobs_task(void *pvParameters)
{
    GlobalState *GLOBAL_STATE = (GlobalState *)pvParameters;

    /* ================================================================
     *  BUILD-MARKER — deze MOET je in de log zien na flashen
     * ================================================================ */
    ESP_LOGE(TAG, "#################################");
    ESP_LOGE(TAG, "### BUILD CHECK v6 - LOOP MODE ##");
    ESP_LOGE(TAG, "### EN_TEST_MODE = %d         ###", EN_TEST_MODE);
    ESP_LOGE(TAG, "### INTERVAL     = %d ms     ###", EN_TEST_INTERVAL_MS);
    ESP_LOGE(TAG, "#################################");

    job_scheduler_state_t sched = { .need_build = true };

#if EN_TEST_MODE
    ESP_LOGW(TAG, "==============================================");
    ESP_LOGW(TAG, "*** EXTRANONCE TEST MODE ACTIEF ***");
    ESP_LOGW(TAG, "   Version rolling: UIT (mask=0)");
    ESP_LOGW(TAG, "   Interval: %d ms", EN_TEST_INTERVAL_MS);
    ESP_LOGW(TAG, "   Sequentie: 4R->4L->5R->5L->...->16 (LOOP)");
    ESP_LOGW(TAG, "==============================================");
    int initial_interval_ms = EN_TEST_INTERVAL_MS;
#else
    int initial_interval_ms = (int)ASIC_get_asic_job_frequency_ms(GLOBAL_STATE, BIP320_VERSION_ROLLING_MASK);
#endif
    ESP_LOGI(TAG, "ASIC Job Interval: %d ms", initial_interval_ms);
    ESP_LOGI(TAG, "ASIC Ready!");

    while (1) {
#if EN_TEST_MODE
        int job_interval_ms = EN_TEST_INTERVAL_MS;
#else
        uint32_t active_mask = (sched.current_work != NULL)
                               ? (sched.current_work_sent ? sched.current_work->version_mask : sched.current_version_mask)
                               : BIP320_VERSION_ROLLING_MASK;
        int job_interval_ms = (int)ASIC_get_asic_job_frequency_ms(GLOBAL_STATE, active_mask);
#endif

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

#if EN_TEST_MODE
            /* Reset alleen bij clean_jobs of eerste keer.
             * Bij clean_jobs=false: behoud de test-state, ga door waar
             * we gebleven waren. Zo verstoort een pool-notify de lopende
             * 25-stappen cyclus NIET.
             */
            if (new_work->clean_jobs || !sched.en_test.initialized) {
                sched.en_test.round++;
                en_test_reset(&sched.en_test);
                ESP_LOGI(TAG, "EN test: RESET (clean_jobs=%d) ronde=%u start=0x%016" PRIx64,
                         (int)new_work->clean_jobs,
                         (unsigned)sched.en_test.round,
                         en_test_current(&sched.en_test));
                sched.extranonce_2 = en_test_current(&sched.en_test);
                sched.need_build = true;
            } else {
                /* Behoud huidige stap: geen need_build forceren als we
                 * midden in de sequentie zitten — de bestaande cyclus
                 * loopt gewoon door via de gewone timer.
                 */
                if (!sched.en_test.initialized) {
                    sched.need_build = true;
                }
            }
#else
            en_test_reset(&sched.en_test);
            sched.extranonce_2 = en_test_current(&sched.en_test);
            sched.need_build = true;
#endif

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
#if EN_TEST_MODE
            if (sched.current_version_mask != 0) {
                ESP_LOGW(TAG, "Set chip version rolls 0 (TEST MODE)");
                ASIC_set_version_mask(GLOBAL_STATE, 0);
                sched.current_version_mask = 0;
            }
#else
            if (sched.current_work->version_mask != sched.current_version_mask) {
                uint32_t hw_mask = sched.current_work->version_mask & GLOBAL_STATE->DEVICE_CONFIG.family.asic.hw_version_mask;
                ESP_LOGI(TAG, "Set chip version rolls %i", (int)(hw_mask >> 13));
                ASIC_set_version_mask(GLOBAL_STATE, sched.current_work->version_mask);
                sched.current_version_mask = sched.current_work->version_mask;
            }
#endif
        }

        bool built = false;
        if (sched.need_build) {
            if (mining_build_asic_job(sched.current_work, sched.extranonce_2,
                                      sched.current_work->version,
                                      &sched.active_asic_job)) {
                built = true;
                sched.need_build = false;

#if EN_TEST_MODE
                ESP_LOGI(TAG, "EN [ronde %u] digits=%2u %-5s extranonce2=0x%016" PRIx64,
                         (unsigned)sched.en_test.round,
                         (unsigned)sched.en_test.digit_count,
                         sched.en_test.left_aligned ? "LEFT" : "RIGHT",
                         sched.extranonce_2);
#endif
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
