#
# Copyright 2021-2026 the Pacemaker project contributors
#
# The version control history for this file may have further details.
#
# This source code is licensed under the GNU General Public License version 2
# or later (GPLv2+) WITHOUT ANY WARRANTY.
#

WRAPPED = abort
WRAPPED += calloc
WRAPPED += endgrent
WRAPPED += fopen
WRAPPED += getenv
WRAPPED += getpid
WRAPPED += getgrent
WRAPPED += getpwnam
WRAPPED += readlink
WRAPPED += realloc
WRAPPED += setenv
WRAPPED += setgrent
WRAPPED += strdup
WRAPPED += unsetenv

if WRAPPABLE_FOPEN64
WRAPPED += fopen64
endif

LDFLAGS_WRAP = $(foreach fn,$(WRAPPED),-Wl,--wrap=$(fn))
