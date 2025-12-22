#include "battery.h"
#include <zephyr/drivers/adc.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/devicetree.h>
#include <zephyr/logging/log.h>

LOG_MODULE_REGISTER(battery, LOG_LEVEL_INF);

#if DT_NODE_HAS_STATUS(DT_PATH(vbatt), okay)

#define VBATT_FULL_OHMS    DT_PROP(DT_PATH(vbatt), full_ohms)
#define VBATT_OUTPUT_OHMS  DT_PROP(DT_PATH(vbatt), output_ohms)

const struct adc_dt_spec batt_adc = ADC_DT_SPEC_GET(DT_PATH(vbatt));  // Or BY_ALIAS if aliased

static const struct gpio_dt_spec enable_gpio =
    GPIO_DT_SPEC_GET_OR(DT_PATH(vbatt), power_gpios, {0});

static int16_t adc_sample_buffer;

int battery_init(void)
{
    if (!device_is_ready(batt_adc.dev)) {
        LOG_ERR("ADC device not ready");
        return -ENODEV;
    }

    if (!device_is_ready(enable_gpio.port)) {
        LOG_WRN("Battery divider GPIO not available");
        return -ENODEV;
    }

    return 0;  // No manual channel setup needed with dt_spec
}

int battery_read(void)
{
    int32_t battery_mv = 0;
    if (!device_is_ready(enable_gpio.port)) {
        return -1;
    }

    int ret = gpio_pin_set_dt(&enable_gpio, 1);
    if (ret < 0) {
        LOG_ERR("Failed to enable divider: %d", ret);
        return ret;
    }

    k_sleep(K_MSEC(2));

    struct adc_sequence sequence = {
        .buffer      = &adc_sample_buffer,
        .buffer_size = sizeof(adc_sample_buffer),
    };

    adc_sequence_init_dt(&batt_adc, &sequence);

    ret = adc_read(batt_adc.dev, &sequence);
    if (ret < 0) {
        LOG_ERR("ADC read failed: %d", ret);
        goto disable_divider;
    }

    int32_t mv_at_pin = adc_sample_buffer;
    

    ret = adc_raw_to_millivolts_dt(&batt_adc, &mv_at_pin);
    if (ret < 0) {
        LOG_ERR("Conversion failed: %d", ret);
        goto disable_divider;
    }

    battery_mv = mv_at_pin * VBATT_FULL_OHMS / VBATT_OUTPUT_OHMS;

    LOG_INF("Battery voltage: %d mV", (int)battery_mv);

disable_divider:
    gpio_pin_set_dt(&enable_gpio, 0);

    return (ret < 0) ? ret : (int)battery_mv;
}

#else
// Fallback as in your code
int battery_init(void) { LOG_INF("Battery measurement not supported"); return -ENOTSUP; }
int battery_read(void) { return -1; }
#endif