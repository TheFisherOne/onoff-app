
#ifndef BATTERY_H
#define BATTERY_H

#include <zephyr/kernel.h>

/**
 * @brief Initialize the battery measurement subsystem (ADC + GPIO).
 *
 * Must be called once before any battery_read() calls.
 *
 * @return 0 on success, negative errno on failure.
 */
int battery_init(void);

/**
 * @brief Read the current battery voltage.
 *
 * Enables the voltage divider, performs an ADC measurement,
 * disables the divider, and returns the battery voltage in millivolts.
 *
 * @return Battery voltage in mV (>0), or negative errno on failure.
 */
int battery_read(void);

#endif /* BATTERY_H */