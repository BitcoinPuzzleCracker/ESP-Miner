#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "create_jobs_task.h"
#include "work_queue.h"
#include "global.h"
#include "utils.h"
#include "stratum_api.h"
#include "mining.h"

static const char *TAG = "create_jobs_task";

#ifndef EN_TEST_MODE
#define EN_TEST_MODE 1
#endif

#ifndef EN_TEST_MIN_DIGITS
#define EN_TEST_MIN_DIGITS 4
#endif

#ifndef EN_TEST_MAX_DIGITS_8B
#define EN_TEST_MAX_DIGITS_8B 16
#endif

typedef enum {
    EN_ALIGN_LEFT = 0,
    EN_ALIGN_RIGHT = 1
} en_align_t;

typedef struct {
    bool enabled;
    int digits;          /* 4 .. max_digits */
    int max_digits;      /* bijv. 16 voor 8 bytes, 8 voor 4 bytes */
    en_align_t align;    /* EN_ALIGN_LEFT of EN_ALIGN_RIGHT */
    uint64_t raw_val;    /* gegenereerde waarde voor huidige digits */
    uint32_t round;      /* teller van voltooide 4..max_digits cycli */
    bool initialized;
} en_test_state_t;

typedef struct {
    uint8_t *extranonce_2;
    size_t extranonce_2_len;
    int job_interval_ms;
    bool need_build;
    en_test_state_t en_test;
} job_scheduler_t;

static int en_test_get_max_digits(size_t en2_len)
{
    int hex_capacity = (int)(en2_len * 2);
    if (hex_capacity < EN_TEST_MIN_DIGITS) {
        return hex_capacity;
    }
    if (hex_capacity > EN_TEST_MAX_DIGITS_8B) {
        return EN_TEST_MAX_DIGITS_8B;
    }
    return hex_capacity;
}

static uint64_t en_test_random_for_digits(int digits)
{
    if (digits <= 0) {
        return 0;
    }
    uint64_t r = ((uint64_t)esp_random() << 32) | (uint64_t)esp_random();
    if (digits >= 16) {
        return r;
    }
    uint64_t mask = (1ULL << (digits * 4)) - 1ULL;
    return r & mask;
}

static void en_test_generate_step(en_test_state_t *t, int digits, en_align_t align)
{
    t->digits = digits;
    t->align = align;
    /* Alleen bij de start van een nieuwe digit-lengte (LEFT) verse random genereren,
       zodat LEFT en RIGHT op dezelfde lengte exact dezelfde random waarde hashen. */
    if (align == EN_ALIGN_LEFT || t->raw_val == 0) {
        t->raw_val = en_test_random_for_digits(digits);
    }
}

static void en_test_hard_reset(en_test_state_t *t, size_t en2_len)
{
    t->enabled = (EN_TEST_MODE != 0);
    t->max_digits = en_test_get_max_digits(en2_len);
    t->round = 0;
    t->initialized = true;

    if (t->max_digits < EN_TEST_MIN_DIGITS) {
        t->digits = t->max_digits > 0 ? t->max_digits : 1;
        t->align = EN_ALIGN_LEFT;
        t->raw_val = en_test_random_for_digits(t->digits);
        return;
    }

    t->raw_val = 0;
    en_test_generate_step(t, EN_TEST_MIN_DIGITS, EN_ALIGN_LEFT);
}

static void en_test_ensure_init(en_test_state_t *t, size_t en2_len)
{
    int desired_max = en_test_get_max_digits(en2_len);
    if (!t->initialized || t->enabled != (EN_TEST_MODE != 0) || t->max_digits != desired_max) {
        en_test_hard_reset(t, en2_len);
    }
}

static void en_test_advance(en_test_state_t *t)
{
    if (!t->enabled) {
        return;
    }
    if (t->max_digits < EN_TEST_MIN_DIGITS) {
        t->raw_val = en_test_random_for_digits(t->digits);
        t->align = (t->align == EN_ALIGN_LEFT) ? EN_ALIGN_RIGHT : EN_ALIGN_LEFT;
        return;
    }

    if (t->align == EN_ALIGN_LEFT) {
        /* Zelfde digits en dezelfde waarde, nu rechts uitgelijnd */
        en_test_generate_step(t, t->digits, EN_ALIGN_RIGHT);
    } else {
        /* Volgende digit-lengte; na max_digits direct terug naar min_digits zonder reset-stop */
        int next_digits = t->digits + 1;
        if (next_digits > t->max_digits) {
            next_digits = EN_TEST_MIN_DIGITS;
            t->round++;
        }
        t->raw_val = 0;
        en_test_generate_step(t, next_digits, EN_ALIGN_LEFT);
    }
}

static void en_test_format_hex(const en_test_state_t *t, char *hex_out, size_t hex_out_len)
{
    int total_hex = t->max_digits;
    if (total_hex <= 0) {
        if (hex_out_len > 0) hex_out[0] = '\0';
        return;
    }
    if ((size_t)(total_hex + 1) > hex_out_len) {
        total_hex = (int)hex_out_len - 1;
    }

    for (int i = 0; i < total_hex; i++) {
        hex_out[i] = '0';
    }
    hex_out[total_hex] = '\0';

    int d = t->digits;
    if (d > total_hex) d = total_hex;
    if (d < 1) d = 1;

    char buf[20];
    snprintf(buf, sizeof(buf), "%016" PRIX64, t->raw_val);
    const char *src = &buf[16 - d];

    if (t->align == EN_ALIGN_LEFT) {
        memcpy(&hex_out[0], src, (size_t)d);
    } else {
        memcpy(&hex_out[total_hex - d], src, (size_t)d);
    }
}

static void en_test_apply_to_extranonce2(const en_test_state_t *t, uint8_t *en2, size_t en2_len)
{
    memset(en2, 0, en2_len);
    char hex_buf[33];
    en_test_format_hex(t, hex_buf, sizeof(hex_buf));

    size_t hex_len = strlen(hex_buf);
    for (size_t i = 0; i < en2_len && (i * 2 + 1) < hex_len; i++) {
        unsigned int byte_val = 0;
        if (sscanf(&hex_buf[i * 2], "%2x", &byte_val) == 1) {
            en2[i] = (uint8_t)byte_val;
        }
    }
}

static void en_test_log_state(const en_test_state_t *t, const uint8_t *en2, size_t en2_len)
{
    char hex_buf[33];
    en_test_format_hex(t, hex_buf, sizeof(hex_buf));

    char en2_hex[65];
    size_t max_bytes = en2_len;
    if (max_bytes > 32) max_bytes = 32;
    for (size_t i = 0; i < max_bytes; i++) {
        snprintf(&en2_hex[i * 2], 3, "%02X", en2[i]);
    }
    en2_hex[max_bytes * 2] = '\0';

    ESP_LOGI(TAG, "EN_TEST [round=%" PRIu32 " digits=%d/%d align=%s] pattern=%s en2=%s",
             t->round,
             t->digits,
             t->max_digits,
             (t->align == EN_ALIGN_LEFT) ? "LEFT" : "RIGHT",
             hex_buf,
             en2_hex);
}

static bool prepare_extranonce2(job_scheduler_t *sched, GlobalState *GLOBAL_STATE, bool advance_step)
{
    size_t extranonce_2_len = GLOBAL_STATE->extranonce_2_len;
    if (extranonce_2_len == 0 || extranonce_2_len > 16) {
        ESP_LOGE(TAG, "Invalid extranonce_2_len: %zu", extranonce_2_len);
        return false;
    }

    if (sched->extranonce_2 == NULL || sched->extranonce_2_len != extranonce_2_len) {
        free(sched->extranonce_2);
        sched->extranonce_2 = (uint8_t *)malloc(extranonce_2_len);
        if (sched->extranonce_2 == NULL) {
            ESP_LOGE(TAG, "Failed to allocate extranonce_2");
            sched->extranonce_2_len = 0;
            return false;
        }
        sched->extranonce_2_len = extranonce_2_len;
        sched->en_test.initialized = false;
    }

    en_test_ensure_init(&sched->en_test, extranonce_2_len);

    if (sched->en_test.enabled) {
        if (advance_step) {
            en_test_advance(&sched->en_test);
        }
        en_test_apply_to_extranonce2(&sched->en_test, sched->extranonce_2, sched->extranonce_2_len);
        en_test_log_state(&sched->en_test, sched->extranonce_2, sched->extranonce_2_len);
    } else {
        if (advance_step || sched->extranonce_2[0] == 0) {
            for (size_t i = 0; i < extranonce_2_len; i++) {
                sched->extranonce_2[i] = (uint8_t)(esp_random() & 0xFF);
            }
        }
    }

    return true;
}

static bool build_and_enqueue_job(job_scheduler_t *sched, GlobalState *GLOBAL_STATE, mining_notify *current_job)
{
    if (current_job == NULL || sched->extranonce_2 == NULL || sched->extranonce_2_len == 0) {
        return false;
    }

    bm1397_job_t *job = (bm1397_job_t *)malloc(sizeof(bm1397_job_t));
    if (job == NULL) {
        ESP_LOGE(TAG, "Failed to allocate bm1397_job_t");
        return false;
    }

    uint8_t extranonce_2_copy[16];
    memset(extranonce_2_copy, 0, sizeof(extranonce_2_copy));
    memcpy(extranonce_2_copy, sched->extranonce_2, sched->extranonce_2_len);

    job->extranonce_2 = extranonce_2_copy;
    job->extranonce_2_len = sched->extranonce_2_len;
    job->job = current_job;

    xQueueSend(GLOBAL_STATE->ASIC_jobs_queue, &job, portMAX_DELAY);
    sched->need_build = false;
    return true;
}

static TickType_t compute_wait_ticks(const job_scheduler_t *sched, int64_t now_ms, int64_t last_job_ms)
{
    if (sched->need_build) {
        return 0;
    }
    if (sched->job_interval_ms <= 0 || last_job_ms <= 0) {
        return portMAX_DELAY;
    }
    int64_t elapsed_ms = now_ms - last_job_ms;
    if (elapsed_ms >= (int64_t)sched->job_interval_ms) {
        return 0;
    }
    uint32_t remaining_ms = (uint32_t)((int64_t)sched->job_interval_ms - elapsed_ms);
    return pdMS_TO_TICKS(remaining_ms);
}

void create_jobs_task(void *pvParameters)
{
    GlobalState *GLOBAL_STATE = (GlobalState *)pvParameters;
    mining_notify *current_job = NULL;

    job_scheduler_t sched = {0};
    sched.job_interval_ms = (int)ASIC_get_asic_job_frequency_ms(GLOBAL_STATE);
    int64_t last_job_ms = 0;

    ESP_LOGI(TAG, "create_jobs_task started (EN_TEST_MODE=%d, min=%d, max8b=%d)",
             EN_TEST_MODE, EN_TEST_MIN_DIGITS, EN_TEST_MAX_DIGITS_8B);

    while (1) {
        int64_t now_ms = esp_timer_get_time() / 1000;
        TickType_t wait_ticks = compute_wait_ticks(&sched, now_ms, last_job_ms);

        uint32_t notified_value = 0;
        BaseType_t got_notify = xTaskNotifyWait(0x00, ULONG_MAX, &notified_value, wait_ticks);

        if (got_notify == pdTRUE) {
            mining_notify *new_work = (mining_notify *)xQueueReceive_wait(GLOBAL_STATE->stratum_jobs_queue, 0);
            if (new_work != NULL) {
                if (current_job != NULL && current_job != new_work) {
                    free_mining_notify(current_job);
                }
                current_job = new_work;

                sched.job_interval_ms = (int)ASIC_get_asic_job_frequency_ms(GLOBAL_STATE);

                if (new_work->clean_jobs) {
                    /* Alleen bij true job volledig terug naar 4 random hex-tekens (LEFT) */
                    en_test_hard_reset(&sched.en_test, GLOBAL_STATE->extranonce_2_len);
                    prepare_extranonce2(&sched, GLOBAL_STATE, false);
                    sched.need_build = true;
                    last_job_ms = 0;
                } else {
                    /* Geen reset bij non-clean job; huidige reeks blijft lopen */
                    en_test_ensure_init(&sched.en_test, GLOBAL_STATE->extranonce_2_len);
                    if (sched.extranonce_2 == NULL) {
                        prepare_extranonce2(&sched, GLOBAL_STATE, false);
                    }
                    sched.need_build = true;
                }
            }
        }

        now_ms = esp_timer_get_time() / 1000;
        bool interval_elapsed = (sched.job_interval_ms > 0) &&
                                (last_job_ms == 0 || (now_ms - last_job_ms) >= (int64_t)sched.job_interval_ms);

        if (current_job != NULL && (sched.need_build || interval_elapsed)) {
            bool advance_step = (last_job_ms != 0) && interval_elapsed;
            if (prepare_extranonce2(&sched, GLOBAL_STATE, advance_step)) {
                if (build_and_enqueue_job(&sched, GLOBAL_STATE, current_job)) {
                    last_job_ms = esp_timer_get_time() / 1000;
                }
            }
        }
    }
}
