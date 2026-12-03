/*
 * Copyright 2015-2026 the Pacemaker project contributors
 *
 * The version control history for this file may have further details.
 *
 * This source code is licensed under the GNU Lesser General Public License
 * version 2.1 or later (LGPLv2.1+) WITHOUT ANY WARRANTY.
 */

#ifndef PCMK__INCLUDED_CRM_COMMON_INTERNAL_H
#error "Include <crm/common/internal.h> instead of <iso8601_internal.h> directly"
#endif

#ifndef PCMK__CRM_COMMON_ISO8601_INTERNAL__H
#define PCMK__CRM_COMMON_ISO8601_INTERNAL__H

#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>             // uint8_t, uint32_t
#include <sys/time.h>
#include <time.h>

#include <crm/common/iso8601.h>

#ifdef __cplusplus
extern "C" {
#endif

/* @COMPAT These must be kept in line with the deprecated crm_time_* flags until
 * those are removed
 */
/*!
 * \internal
 * \brief Flags for formatting a \c crm_time_t object as a string
 */
enum pcmk__time_fmt_flags {
    //! Include date (as YYYY-WW-D, YYYY-DDD, or YYYY-MM-DD (default))
    pcmk__time_fmt_date     = (UINT32_C(1) << 0),

    //! Include time (as HH:MM:SS[.UUUUUU]('Z'| ('+'|'-')HH:MM))
    pcmk__time_fmt_time     = (UINT32_C(1) << 1),

    /*!
     * If \c pcmk__time_fmt_time is set:
     * * If this flag is set and \c offset is not 0, include time zone as offset
     *   from UTC ( ('+'|'-')HH:MM).
     * * Otherwise, include 'Z'.
     *
     * If \c pcmk__time_fmt_time is not set, this flag is ignored and neither
     * the time zone nor 'Z' is included.
     */
    pcmk__time_fmt_timezone = (UINT32_C(1) << 2),

    // @COMPAT Nothing sets this internally except tools/iso8601.c (deprecated)
    /*!
     * Format the \c crm_time_t object as a duration. The output contains the
     * following fields:
     * * YYYY year(s)
     * * MM month(s)
     * * DD day(s)
     * * SECONDS[.UUUUUU] second(s)
     * * If SECONDS >= 60, then the following fields in parentheses:
     *   * HOURS hour(s)
     *   * MINUTES minute(s)
     *   * SECONDS[.UUUUUU] second(s)
     *
     * \note This flag causes all other flags except \c pcmk__time_fmt_usecs to
     *       be ignored.
     * \note Negative fields may be formatted incorrectly or confusingly. A
     *       duration should not really have negative fields, but they are
     *       allowed.
     * \note The fields are separated by spaces.
     * \note Years, months, and days are space-padded on the left.
     * \note Fields with zero values are omitted, with the following exceptions:
     *       * If there are no nonzero date fields, the seconds field is
     *         formatted with a value of zero (plus usecs if requested).
     *       * Usecs are included if and only if the \c pcmk__time_fmt_usecs
     *         flag is set and either seconds will be formatted or usecs is
     *         nonzero.
     */
    pcmk__time_fmt_duration = (UINT32_C(1) << 3),

    // @COMPAT Nothing sets this internally except tools/iso8601.c (deprecated)
    /*!
     * If \c pcmk__time_fmt_date is set and \c pcmk__time_fmt_weeks is not set,
     * format date as YYYY-DDD
     */
    pcmk__time_fmt_ordinal  = (UINT32_C(1) << 4),

    // @COMPAT Nothing sets this internally except tools/iso8601.c (deprecated)
    //! If \c pcmk__time_fmt_date is set, format date as YYYY-WW-D
    pcmk__time_fmt_weeks    = (UINT32_C(1) << 5),

    // @COMPAT Nothing sets this internally except tools/iso8601.c (deprecated)
    /*!
     * Format the \c crm_time_t object as the number of seconds since
     * 0001-01-01T00:00:00. The output is in the format SECONDS[.UUUUUU], where
     * usecs are included if and only if \c pcmk__time_fmt_usecs is set.
     *
     * \note This flag causes all other flags except \c pcmk__time_fmt_duration
     *       and \c pcmk__time_fmt_usecs to be ignored.
     * \note If the \c crm_time_t object is a duration, then all years are
     *       treated as having 365 days and all months are treated as having 30
     *       days, for the purpose of computing the number of seconds.
     */
    pcmk__time_fmt_seconds  = (UINT32_C(1) << 8),

    // @COMPAT Nothing sets this internally except tools/iso8601.c (deprecated)
    /*!
     * Format the \c crm_time_t object as the number of seconds since
     * 1970-01-01T00:00:00 (the Unix epoch). The output is in the format
     * SECONDS[.UUUUUU], where usecs are included if and only if
     * \c pcmk__time_fmt_usecs is set.
     *
     * \note This flag causes all other flags except \c pcmk__time_fmt_duration,
     *       \c pcmk__time_fmt_seconds, and \c pcmk__time_fmt_usecs to be
     *       ignored.
     * \note If the \c crm_time_t object is a duration, then all years are
     *       treated as having 365 days and all months are treated as having 30
     *       days, for the purpose of computing the number of seconds.
     */
    pcmk__time_fmt_epoch    = (UINT32_C(1) << 9),

    /*!
     * Format seconds as a floating-point value at microsecond resolution. If
     * not set, seconds are truncated to an integer.
     */
    pcmk__time_fmt_usecs    = (UINT32_C(1) << 10),
};

/*!
 * \internal
 * \brief Check whether a year is positive and representable by four digits
 *
 * \param[in] year  Year
 *
 * \return \c true if \p year is between 1 and 9999 (inclusive), or \c false
 *         otherwise
 */
static inline bool
pcmk__time_valid_year(int year)
{
    return (year >= 1) && (year <= 9999);
}

crm_time_t *pcmk__time_copy(const crm_time_t *source);

bool pcmk__time_is_initialized(const crm_time_t *dt);
long long pcmk__time_get_seconds(const crm_time_t *dt);
long long pcmk__time_to_unix(const crm_time_t *dt);
char *pcmk__time_text(const crm_time_t *dt, int flags);
char *pcmk__time_format_hr(const char *format, const crm_time_t *dt, int usec);
char *pcmk__epoch2str(const time_t *source, uint32_t flags);
char *pcmk__timespec2str(const struct timespec *ts, uint32_t flags);
const char *pcmk__readable_interval(unsigned int interval_ms);

crm_time_t *pcmk__time_parse_duration(const char *period_s);
crm_time_t *pcmk__copy_timet(time_t source_sec);
crm_time_t *pcmk__time_add(const crm_time_t *dt, const crm_time_t *value);
crm_time_t *pcmk__time_subtract(const crm_time_t *dt, const crm_time_t *value);

int pcmk__time_compare(const crm_time_t *a, const crm_time_t *b);

void pcmk__time_log_as(const char *file, const char *function, int line,
                       uint8_t level, const char *prefix, const crm_time_t *dt,
                       uint32_t flags);

#define pcmk__time_log(level, prefix, dt, flags)    \
    pcmk__time_log_as(__FILE__, __func__, __LINE__, level, prefix, dt, flags);

// A date/time or duration
struct crm_time_s {
    // Calendar year (date/time) or number of years (duration)
    int years;

    // Number of months (duration only)
    int months;

    // Ordinal day of year (date/time) or number of days (duration)
    int days;

    // Seconds of day (date/time) or number of seconds (duration)
    int seconds;

    // Seconds offset from UTC (date/time only)
    int offset;

    // True if duration
    bool duration;
};

bool valid_time(const crm_time_t *dt);

#ifdef __cplusplus
}
#endif

#endif // PCMK__CRM_COMMON_ISO8601_INTERNAL__H
