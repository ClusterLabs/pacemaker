#
# Copyright 2022-2026 the Pacemaker project contributors
#
# The version control history for this file may have further details.
#
# This source code is licensed under the GNU General Public License version 2
# or later (GPLv2+) WITHOUT ANY WARRANTY.
#

AM_CPPFLAGS += -I$(top_srcdir)/lib/common

AM_CFLAGS = -DPCMK__UNIT_TESTING
# Add -fno-builtin and -fno-inline to allow mocking realloc.
AM_CFLAGS += -fno-builtin
AM_CFLAGS += -fno-inline

AM_LDFLAGS = $(LDFLAGS_WRAP)

LDADD = $(top_builddir)/lib/common/libcrmcommon_test.la
if BUILD_COVERAGE
LDADD += -lgcov
endif
LDADD += -lcmocka

# check_PROGRAMS should be set in the Makefile.am that includes this file
TESTS = $(check_PROGRAMS)
