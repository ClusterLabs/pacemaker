/*
 * Copyright 2026 the Pacemaker project contributors
 *
 * The version control history for this file may have further details.
 *
 * This source code is licensed under the GNU General Public License version 2
 * or later (GPLv2+) WITHOUT ANY WARRANTY.
 */

#include <crm_internal.h>

#include <stdio.h>          // NULL
#include <stdlib.h>         // free()
#include <glib.h>           // gchar, g_free()
#include <libxml/tree.h>    // xmlNode
#include <libxml/xpath.h>   // xmlXPathObject, etc.

#include <crm/common/unittest_internal.h>
#include <crm/common/xml.h>

/*!
 * \internal
 * \brief Assert that pcmk__xpath_quote() returns an expected expression
 *
 * Also evaluate the expression, to confirm it's valid XPath and that it
 * evaluates to the original string.
 *
 * \param[in] value     String to express in XPath
 * \param[in] expected  Expected XPath expression
 */
static void
assert_quote(const char *value, const char *expected)
{
    gchar *expr = pcmk__xpath_quote(value);
    char *eval = NULL;
    xmlNode *xml = NULL;
    xmlXPathObject *xpath_obj = NULL;

    assert_string_equal(expr, expected);

    xml = pcmk__xml_parse("<xml/>");
    assert_non_null(xml);

    eval = pcmk__assert_asprintf("string(%s)", expr);
    xpath_obj = pcmk__xpath_search(xml->doc, eval);
    assert_non_null(xpath_obj);
    assert_int_equal(xpath_obj->type, XPATH_STRING);
    assert_string_equal((const char *) xpath_obj->stringval,
                        pcmk__s(value, ""));

    xmlXPathFreeObject(xpath_obj);
    free(eval);
    pcmk__xml_free(xml);
    g_free(expr);
}

static void
empty_input(void **state)
{
    assert_quote(NULL, "''");
    assert_quote("", "''");
}

static void
no_quotes(void **state)
{
    assert_quote("node1", "'node1'");
    assert_quote("master-rsc1", "'master-rsc1'");

    // Double quotes need no special treatment inside a single-quoted literal
    assert_quote("a\"b", "'a\"b'");
}

static void
embedded_quotes(void **state)
{
    assert_quote("'", "concat('', \"'\", '')");
    assert_quote("''", "concat('', \"'\", '', \"'\", '')");
    assert_quote("a'b", "concat('a', \"'\", 'b')");
    assert_quote("'leading", "concat('', \"'\", 'leading')");
    assert_quote("trailing'", "concat('trailing', \"'\", '')");
    assert_quote("a'b'c", "concat('a', \"'\", 'b', \"'\", 'c')");
}

static void
injected_expression(void **state)
{
    /* A node or attribute name like this used to end the string literal in a
     * CIB XPath expression and extend the expression with a union step
     */
    assert_quote("x']/" PCMK__XE_TRANSIENT_ATTRIBUTES
                 " | /" PCMK_XE_CIB "/" PCMK_XE_CONFIGURATION
                 " | /nomatch[@a='",

                 "concat('x', \"'\", "
                 "']/" PCMK__XE_TRANSIENT_ATTRIBUTES
                 " | /" PCMK_XE_CIB "/" PCMK_XE_CONFIGURATION
                 " | /nomatch[@a=', "
                 "\"'\", '')");
}

PCMK__UNIT_TEST(NULL, NULL,
                cmocka_unit_test(empty_input),
                cmocka_unit_test(no_quotes),
                cmocka_unit_test(embedded_quotes),
                cmocka_unit_test(injected_expression))
