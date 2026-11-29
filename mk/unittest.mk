#
# Copyright 2022-2026 the Pacemaker project contributors
#
# The version control history for this file may have further details.
#
# This source code is licensed under the GNU General Public License version 2
# or later (GPLv2+) WITHOUT ANY WARRANTY.
#

include $(top_srcdir)/mk/wrap.mk        # LDFLAGS_WRAP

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

AM_TESTS_ENVIRONMENT = G_DEBUG=gc-friendly
AM_TESTS_ENVIRONMENT += MALLOC_CHECK_=2
AM_TESTS_ENVIRONMENT += MALLOC_PERTURB_=$$(($${RANDOM:-256} % 256))
AM_TESTS_ENVIRONMENT += PCMK_CTS_CLI_DIR=$(top_srcdir)/cts/cli
AM_TESTS_ENVIRONMENT += PCMK_schema_directory=$(top_builddir)/xml

LOG_DRIVER = env AM_TAP_AWK='$(AWK)' $(SHELL) $(top_srcdir)/tests/tap-driver.sh
CLEANFILES = *.log *.trs

# check_PROGRAMS should be set in the Makefile.am that includes this file
TESTS = $(check_PROGRAMS)
