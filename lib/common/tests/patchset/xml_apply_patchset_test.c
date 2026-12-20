/*
 * Copyright 2026 the Pacemaker project contributors
 *
 * The version control history for this file may have further details.
 *
 * This source code is licensed under the GNU General Public License version 2
 * or later (GPLv2+) WITHOUT ANY WARRANTY.
 */

#include <crm_internal.h>

#include <glib.h>                           // GString, g_*
#include <libxml/tree.h>                    // xmlNode

#include <crm/common/unittest_internal.h>
#include <crm/common/xml.h>

/* @TODO Some high-level wishlist items:
 * * Test each type of change individually.
 * * Test more combinations of changes within a patchset:
 *   - Changes that are totally separate (for basic sanity)
 *   - Changes that affect the same elements, where the changes may be of the
 *     same type or of different types (patchset may be invalid)
 *   - Changes that are separate but interact. For example, a delete change
 *     affects the relative positions of sibling nodes, so we should test that
 *     create and move changes within the same patchset have their positions
 *     applied correctly.
 * * Test with check_version argument set to true and false in more places.
 * * Thoroughly test changes involving comment nodes -- or likely better still,
 *   start ignoring changes to comments at a compatibility break.
 * * Rename pcmk__element_xpath() to reflect that it applies not only to element
 *   nodes. Clarify its behavior for non-element nodes.
 * * Improve and test patchset validation. For example:
 *   - Non-element patchset (invalid)
 *   - Source and target versions differ but don't appear in a modify change for
 *     the top-level PCMK_XE_CIB element
 *   - Supported node type for creation and XPath matching
 *   - Valid XPath expression
 *   - Unambiguous XPath expression (including for comment nodes)
 *   - No integer overflow or out-of-bounds position values
 *   - PCMK_XE_CHANGE_LIST required for modify change, perhaps. The
 *     diff-2.30.rng schema requires a change-list with one or more change-attr
 *     children. The schema is based on the patchsets that xml_create_patchset()
 *     creates. However, applying a patchset does not currently require a
 *     change-list, and in fact the PCMK_XE_CHANGE_RESULT would make it
 *     redundant.
 */


/*
 * Constructors and setters
 *
 * Some constructor functions in this file should have "create" in their name
 * instead of "new" (see "Constructors" in Pacemaker Development). However,
 * "create" would be confusing since there are many references to "create
 * changes". We would have constructor names like "create_create_change".
 */

/*!
 * \internal
 * \brief Create a \c PCMK_XE_CHANGE element
 *
 * \param[in,out] parent     Parent of newly created element
 * \param[in]     operation  Value for element's \c PCMK_XA_OPERATION attribute
 * \param[in]     path       Value for element's \c PCMK_XA_PATH attribute
 * \param[in]     position   Value for element's \c PCMK_XE_POSITION attribute
 *
 * \return Newly allocated \c PCMK_XE_CHANGE element with the given attributes
 *
 * \note The caller is responsible for freeing the return value using
 *       \c pcmk__xml_free().
 */
static xmlNode *
new_change(xmlNode *parent, const char *operation, const char *path,
           const char *position)
{
    xmlNode *change = pcmk__xe_create(parent, PCMK_XE_CHANGE);

    pcmk__xe_set(change, PCMK_XA_OPERATION, operation);
    pcmk__xe_set(change, PCMK_XA_PATH, path);
    pcmk__xe_set(change, PCMK_XE_POSITION, position);
    return change;
}

/*!
 * \internal
 * \brief Create a \c PCMK_XE_CHANGE element for a delete change
 *
 * \param[in,out] parent  Parent of newly created element. To be valid, this
 *                        should be a \c PCMK_XE_DIFF element.
 * \param[in]     path    Simplified XPath expression matching node to delete
 *                        (see \c pcmk__element_xpath() and
 *                        \c search_v2_xpath())
 *
 * \return Newly allocated \c PCMK_XE_CHANGE element with operation
 *         \c PCMK_VALUE_DELETE and the given path
 *
 * \note The caller is responsible for freeing the return value using
 *       \c pcmk__xml_free().
 */
static inline xmlNode *
new_delete_change(xmlNode *parent, const char *path)
{
    return new_change(parent, PCMK_VALUE_DELETE, path, NULL);
}

/*!
 * \internal
 * \brief Create a \c PCMK_XE_DIFF element
 *
 * \param[in] format  Value for element's \c PCMK_XA_FORMAT attribute. To be
 *                    valid, this should be \c "2".
 *
 * \return Newly allocated \c PCMK_XE_DIFF element with the given format
 *
 * \note The \c diff-2.30.rng schema requires a \c PCMK_XE_VERSION child, but
 *       \c xml_apply_patchset() does not. The schema was written as a
 *       description of the \c xml_create_patchset() return value.
 * \note The caller is responsible for freeing the return value using
 *       \c pcmk__xml_free().
 */
static xmlNode *
new_patchset(const char *format)
{
    xmlNode *patchset = pcmk__xe_create(NULL, PCMK_XE_DIFF);

    pcmk__xe_set(patchset, PCMK_XA_FORMAT, format);
    return patchset;
}

/*!
 * \internal
 * \brief Set version attributes in an XML element
 *
 * \param[in,out] xml          XML element
 * \param[in]     admin_epoch  Value for \c PCMK_XA_ADMIN_EPOCH
 * \param[in]     epoch        Value for \c PCMK_XA_EPOCH
 * \param[in]     num_updates  Value for \c PCMK_XA_NUM_UPDATES
 *
 * \note Valid attribute values must be nonnegative integers. This function
 *       takes string arguments so that we can test invalid values.
 */
static void
set_version_attrs(xmlNode *xml, const char *admin_epoch, const char *epoch,
                  const char *num_updates)
{
    pcmk__xe_set(xml, PCMK_XA_ADMIN_EPOCH, admin_epoch);
    pcmk__xe_set(xml, PCMK_XA_EPOCH, epoch);
    pcmk__xe_set(xml, PCMK_XA_NUM_UPDATES, num_updates);
}


/*
 * Helper macros for \c PCMK_XE_OP_DEFAULTS
 */

/* ID for \c PCMK_XE_META_ATTRIBUTES child of \c PCMK_XE_OP_DEFAULTS, and prefix
 * for its descendants' IDs
 */
#define OP_DEFAULTS_META "op-defaults-meta"

/*!
 * \internal
 * \brief Construct an ID for a \c PCMK_XE_OP_DEFAULTS meta-attribute nvpair
 *
 * \param[in] attr  Meta-attribute base name
 *
 * \return \p attr prefixed with <tt>OP_DEFAULTS_META "-"</tt>
 */
#define OP_DEFAULTS_META_ATTR_ID(attr) OP_DEFAULTS_META "-" attr

/*!
 * \internal
 * \brief Construct a name for a \c PCMK_XE_OP_DEFAULTS meta-attribute nvpair
 *
 * \param[in] attr  Meta-attribute base name
 *
 * \return \p attr suffixed with \c "-name"
 */
#define ATTR_NAME(attr) attr "-name"

/*!
 * \internal
 * \brief Construct a value for a \c PCMK_XE_OP_DEFAULTS meta-attribute nvpair
 *
 * \param[in] attr  Meta-attribute base name
 *
 * \return \p attr suffixed with \c "-value"
 */
#define ATTR_VALUE(attr) attr "-value"

// Op defaults meta-attribute base names
#define ATTR1 "attr1"
#define ATTR2 "attr2"


/*
 * Base CIB and XPath macros
 */

// Base CIB to which changes are applied
#define ORIG_CIB                                                            \
    "<" PCMK_XE_CIB                                                         \
    " " PCMK_XA_ADMIN_EPOCH "='2'"                                          \
    " " PCMK_XA_EPOCH "='4'"                                                \
    " " PCMK_XA_NUM_UPDATES "='6'>"                                         \
        "<" PCMK_XE_CONFIGURATION ">"                                       \
            "<" PCMK_XE_CRM_CONFIG "/>"                                     \
            "<" PCMK_XE_NODES "/>"                                          \
            "<" PCMK_XE_RESOURCES "/>"                                      \
            "<" PCMK_XE_CONSTRAINTS "/>"                                    \
            "<" PCMK_XE_RSC_DEFAULTS "/>"                                   \
            "<" PCMK_XE_OP_DEFAULTS ">"                                     \
                "<" PCMK_XE_META_ATTRIBUTES                                 \
                " " PCMK_XA_ID "='" OP_DEFAULTS_META "'"                    \
                ">"                                                         \
                    "<" PCMK_XE_NVPAIR                                      \
                    " " PCMK_XA_ID "='" OP_DEFAULTS_META_ATTR_ID(ATTR1) "'" \
                    " " PCMK_XA_NAME "='" ATTR_NAME(ATTR1) "'"              \
                    " " PCMK_XA_VALUE "='" ATTR_VALUE(ATTR1) "'"            \
                    "/>"                                                    \
                    "<" PCMK_XE_NVPAIR                                      \
                    " " PCMK_XA_ID "='" OP_DEFAULTS_META_ATTR_ID(ATTR2) "'" \
                    " " PCMK_XA_NAME "='" ATTR_NAME(ATTR2) "'"              \
                    " " PCMK_XA_VALUE "='" ATTR_VALUE(ATTR2) "'"            \
                    "/>"                                                    \
                "</" PCMK_XE_META_ATTRIBUTES ">"                            \
            "</" PCMK_XE_OP_DEFAULTS ">"                                    \
        "</" PCMK_XE_CONFIGURATION ">"                                      \
        "<" PCMK_XE_STATUS "/>"                                             \
    "</" PCMK_XE_CIB ">"

#define CONFIGURATION_XPATH "/" PCMK_XE_CIB "/" PCMK_XE_CONFIGURATION
#define OP_DEFAULTS_XPATH CONFIGURATION_XPATH "/" PCMK_XE_OP_DEFAULTS

#define OP_DEFAULTS_META_XPATH                      \
    OP_DEFAULTS_XPATH "/" PCMK_XE_META_ATTRIBUTES   \
    "[@" PCMK_XA_ID "='" OP_DEFAULTS_META "']"


/*
 * Wrapper macros for CMocka assertions
 */

/*!
 * \internal
 * \brief Assert that two XML trees are equal
 *
 * Equality is checked by first serializing each XML tree as a string and then
 * comparing the strings.
 *
 * \param[in] xml1  First XML tree to compare (<tt>const xmlNode *</tt>)
 * \param[in] xml2  Second XML tree to compare (<tt>const xmlNode *</tt>)
 */
#define assert_xml_equal(xml1, xml2) do {           \
        GString *buf1 = g_string_sized_new(1024);   \
        GString *buf2 = g_string_sized_new(1024);   \
                                                    \
        pcmk__xml_string(xml1, 0, buf1, 0);         \
        pcmk__xml_string(xml2, 0, buf2, 0);         \
        assert_string_equal(buf1->str, buf2->str);  \
                                                    \
        g_string_free(buf1, true);                  \
        g_string_free(buf2, true);                  \
    } while (0)

/*!
 * \internal
 * \brief Assert that a patchset is applied as expected
 *
 * This applies the given patchset to \c ORIG_CIB and asserts that the
 * \c xml_apply_patchset() return code and the resulting CIB are as expected.
 *
 * \param[in] patchset           Patchset to apply (<tt>const xmlNode *</tt>)
 * \param[in] expected_rc        Expected \c xml_apply_patchset() return code
 *                               (<tt>const char *</tt>)
 * \param[in] expected_result_s  String respresentation of expected result CIB
 *                               (<tt>const char *</tt>)
 */
#define assert_apply_patchset(patchset, expected_rc,                    \
                              expected_result_s) do {                   \
                                                                        \
        xmlNode *cib = pcmk__xml_parse(ORIG_CIB);                       \
        xmlNode *expected_result = pcmk__xml_parse(expected_result_s);  \
        int rc = pcmk_ok;                                               \
                                                                        \
        assert_non_null(cib);                                           \
        assert_non_null(expected_result);                               \
                                                                        \
        rc = xml_apply_patchset(cib, patchset, true);                   \
        assert_int_equal(rc, expected_rc);                              \
        assert_xml_equal(cib, expected_result);                         \
                                                                        \
        pcmk__xml_free(cib);                                            \
        pcmk__xml_free(expected_result);                                \
    } while (0)


/*
 * Tests
 */

/*!
 * \internal
 * \brief Apply a patchset to a \c NULL CIB
 *
 * Calling \c xml_apply_patchset() with a \c NULL \c xml argument fails with
 * \c -EINVAL.
 *
 * \param[in] state  Ignored
 */
static void
null_cib(void **state)
{
    xmlNode *patchset = new_patchset("2");

    assert_int_equal(xml_apply_patchset(NULL, NULL, true), -EINVAL);
    assert_int_equal(xml_apply_patchset(NULL, NULL, false), -EINVAL);
    assert_int_equal(xml_apply_patchset(NULL, patchset, true), -EINVAL);
    assert_int_equal(xml_apply_patchset(NULL, patchset, false), -EINVAL);

    pcmk__xml_free(patchset);
}

/*!
 * \internal
 * \brief Apply a \c NULL patchset
 *
 * A \c NULL patchset is valid and has no effect.
 *
 * \param[in] state  Ignored
 */
static void
null_patchset(void **state)
{
    assert_apply_patchset(NULL, pcmk_ok, ORIG_CIB);
}

/*!
 * \internal
 * \brief Apply an empty patchset
 *
 * A patchset with correct format and no children is valid and has no effect.
 *
 * \param[in] state  Ignored
 *
 * \note The \c diff-2.30.rng schema requires one or more \c PCMK_XE_CHANGE
 *       children, but \c xml_apply_patchset() does not. The schema was written
 *       as a description of the \c xml_create_patchset() return value.
 */
static void
empty_patchset(void **state)
{
    xmlNode *patchset = new_patchset("2");

    assert_apply_patchset(patchset, pcmk_ok, ORIG_CIB);
    pcmk__xml_free(patchset);
}

// Relative to ORIG_CIB, PCMK_XE_OP_DEFAULTS has been deleted
#define DELETE_VALID_WITHOUT_ID_RESULT      \
    "<" PCMK_XE_CIB                         \
    " " PCMK_XA_ADMIN_EPOCH "='2'"          \
    " " PCMK_XA_EPOCH "='4'"                \
    " " PCMK_XA_NUM_UPDATES "='6'>"         \
        "<" PCMK_XE_CONFIGURATION ">"       \
            "<" PCMK_XE_CRM_CONFIG "/>"     \
            "<" PCMK_XE_NODES "/>"          \
            "<" PCMK_XE_RESOURCES "/>"      \
            "<" PCMK_XE_CONSTRAINTS "/>"    \
            "<" PCMK_XE_RSC_DEFAULTS "/>"   \
        "</" PCMK_XE_CONFIGURATION ">"      \
        "<" PCMK_XE_STATUS "/>"             \
    "</" PCMK_XE_CIB ">"

/*!
 * \internal
 * \brief Apply a valid patchset that deletes an element without using an ID
 *
 * \param[in] state  Ignored
 */
static void
delete_valid_without_id(void **state)
{
    xmlNode *patchset = new_patchset("2");

    // Deletes PCMK_XE_OP_DEFAULTS. OP_DEFAULTS_XPATH does not contain an ID.
    new_delete_change(patchset, OP_DEFAULTS_XPATH);

    assert_apply_patchset(patchset, pcmk_ok, DELETE_VALID_WITHOUT_ID_RESULT);

    pcmk__xml_free(patchset);
}

// Relative to ORIG_CIB, the child of PCMK_XE_OP_DEFAULTS has been deleted
#define DELETE_VALID_WITH_ID_RESULT         \
    "<" PCMK_XE_CIB                         \
    " " PCMK_XA_ADMIN_EPOCH "='2'"          \
    " " PCMK_XA_EPOCH "='4'"                \
    " " PCMK_XA_NUM_UPDATES "='6'>"         \
        "<" PCMK_XE_CONFIGURATION ">"       \
            "<" PCMK_XE_CRM_CONFIG "/>"     \
            "<" PCMK_XE_NODES "/>"          \
            "<" PCMK_XE_RESOURCES "/>"      \
            "<" PCMK_XE_CONSTRAINTS "/>"    \
            "<" PCMK_XE_RSC_DEFAULTS "/>"   \
            "<" PCMK_XE_OP_DEFAULTS "/>"    \
        "</" PCMK_XE_CONFIGURATION ">"      \
        "<" PCMK_XE_STATUS "/>"             \
    "</" PCMK_XE_CIB ">"

/*!
 * \internal
 * \brief Apply a valid patchset that deletes an element using an ID
 *
 * \param[in] state  Ignored
 */
static void
delete_valid_with_id(void **state)
{
    xmlNode *patchset = new_patchset("2");

    /* Deletes the PCMK_XE_META_ATTRIBUTES child of PCMK_XE_OP_DEFAULTS.
     * OP_DEFAULTS_META_XPATH contains an ID.
     */
    new_delete_change(patchset, OP_DEFAULTS_META_XPATH);

    assert_apply_patchset(patchset, pcmk_ok, DELETE_VALID_WITH_ID_RESULT);

    pcmk__xml_free(patchset);
}

/* Relative to ORIG_CIB, the PCMK_XE_NVPAIR with ID
 * OP_DEFAULTS_META_ATTR_ID(ATTR1) has been deleted
 */
#define DELETE_AMBIGUOUS_RESULT                                             \
    "<" PCMK_XE_CIB                                                         \
    " " PCMK_XA_ADMIN_EPOCH "='2'"                                          \
    " " PCMK_XA_EPOCH "='4'"                                                \
    " " PCMK_XA_NUM_UPDATES "='6'>"                                         \
        "<" PCMK_XE_CONFIGURATION ">"                                       \
            "<" PCMK_XE_CRM_CONFIG "/>"                                     \
            "<" PCMK_XE_NODES "/>"                                          \
            "<" PCMK_XE_RESOURCES "/>"                                      \
            "<" PCMK_XE_CONSTRAINTS "/>"                                    \
            "<" PCMK_XE_RSC_DEFAULTS "/>"                                   \
            "<" PCMK_XE_OP_DEFAULTS ">"                                     \
                "<" PCMK_XE_META_ATTRIBUTES                                 \
                " " PCMK_XA_ID "='" OP_DEFAULTS_META "'"                    \
                ">"                                                         \
                    "<" PCMK_XE_NVPAIR                                      \
                    " " PCMK_XA_ID "='" OP_DEFAULTS_META_ATTR_ID(ATTR2) "'" \
                    " " PCMK_XA_NAME "='" ATTR_NAME(ATTR2) "'"              \
                    " " PCMK_XA_VALUE "='" ATTR_VALUE(ATTR2) "'"            \
                    "/>"                                                    \
                "</" PCMK_XE_META_ATTRIBUTES ">"                            \
            "</" PCMK_XE_OP_DEFAULTS ">"                                    \
        "</" PCMK_XE_CONFIGURATION ">"                                      \
        "<" PCMK_XE_STATUS "/>"                                             \
    "</" PCMK_XE_CIB ">"

/*!
 * \internal
 * \brief Apply a patchset that deletes an element using an ambiguous path
 *
 * Applying a delete change deletes only the first matched node.
 *
 * This function's patchset consists of a delete change whose path matches two
 * nodes. The \c PCMK_XE_META_ATTRIBUTES element with ID \c OP_DEFAULTS_META
 * contains two \c PCMK_XE_NVPAIR children, each with a unique ID. The delete
 * change's path specifies a \c PCMK_XE_NVPAIR element but does not specify an
 * ID for the \c PCMK_XE_NVPAIR, so it matches both of them. However, only the
 * first one is deleted.
 *
 * @TODO Is this desirable? Perhaps we should fail to match a node that has an
 * ID attribute if the change's path doesn't specify an ID attribute for it.
 * Note that when Pacemaker generates a patchset (via \c xml_create_patchset()),
 * changes are unambiguous. This situation is possible only when applying a
 * user-created or user-modified patchset, or when applying a Pacemaker-created
 * patchset to an XML tree other than the one used as the source for creation.
 *
 * \param[in] state  Ignored
 */
static void
delete_ambiguous(void **state)
{
    xmlNode *patchset = new_patchset("2");

    new_delete_change(patchset, OP_DEFAULTS_META_XPATH "/" PCMK_XE_NVPAIR);

    assert_apply_patchset(patchset, pcmk_ok, DELETE_AMBIGUOUS_RESULT);

    pcmk__xml_free(patchset);
}

/*!
 * \internal
 * \brief Apply a patchset with an invalid format
 *
 * Applying a patchset whose \c PCMK_XA_FORMAT attribute is missing, is
 * unparsable as an \c int, or parses to an \c int other with 2, fails with
 * \c -EINVAL and leaves the CIB unchanged.
 *
 * \param[in] state  Ignored
 *
 * \todo A format value that begins with numeric input but has trailing garbage
 *       is considered valid. For example, "2b" parses to 2. This is due to the
 *       behavior of \c pcmk__xe_get_int(). Consider whether we should be
 *       stricter when parsing integer attributes from XML, but note that the
 *       implications may be far-reaching.
 */
static void
invalid_format(void **state)
{
    xmlNode *patchset = new_patchset(NULL);

    // Simple change lets us verify that the patchset's changes are not applied
    new_delete_change(patchset, OP_DEFAULTS_XPATH);

    // Format is unset
    assert_apply_patchset(patchset, -EINVAL, ORIG_CIB);

    // Format is unparsable as an int
    pcmk__xe_set(patchset, PCMK_XA_FORMAT, "bad");
    assert_apply_patchset(patchset, -EINVAL, ORIG_CIB);

    // Format is set to a number other than 2
    pcmk__xe_set(patchset, PCMK_XA_FORMAT, "1");
    assert_apply_patchset(patchset, -EINVAL, ORIG_CIB);

    pcmk__xml_free(patchset);
}

/*!
 * \internal
 * \brief Apply a patchset with valid source version
 *
 * Applying a patchset whose source version matches the version in the original
 * CIB (that is, the XML to which the patchset is applied), when the target
 * version is absent or valid, succeeds.
 *
 * \param[in] state  Ignored
 */
static void
valid_source_version(void **state)
{
    xmlNode *patchset = new_patchset("2");
    xmlNode *version = pcmk__xe_create(patchset, PCMK_XE_VERSION);
    xmlNode *source = pcmk__xe_create(version, PCMK_XE_SOURCE);
    xmlNode *target = NULL;

    // Simple change lets us verify that the patchset's changes are applied
    new_delete_change(patchset, OP_DEFAULTS_XPATH);

    // ORIG_CIB has versions "2", "4", "6"; source must match
    set_version_attrs(source, "2", "4", "6");

    // No target version
    assert_apply_patchset(patchset, pcmk_ok, DELETE_VALID_WITHOUT_ID_RESULT);

    // Valid target version (newer than source)
    target = pcmk__xe_create(version, PCMK_XE_TARGET);
    set_version_attrs(target, "2", "4", "7");
    assert_apply_patchset(patchset, pcmk_ok, DELETE_VALID_WITHOUT_ID_RESULT);

    pcmk__xml_free(patchset);
}

/*!
 * \internal
 * \brief Apply a patchset with valid target version
 *
 * Applying a patchset whose target version is newer than the version in the
 * original CIB (that is, the XML to which the patchset is applied), when the
 * source version is absent or valid, succeeds.
 *
 * \param[in] state  Ignored
 */
static void
valid_target_version(void **state)
{
    xmlNode *patchset = new_patchset("2");
    xmlNode *version = pcmk__xe_create(patchset, PCMK_XE_VERSION);
    xmlNode *source = NULL;
    xmlNode *target = pcmk__xe_create(version, PCMK_XE_TARGET);

    // Simple change lets us verify that the patchset's changes are applied
    new_delete_change(patchset, OP_DEFAULTS_XPATH);

    // ORIG_CIB has versions "2", "4", "6"; target must be newer

    // No source version

    /* Newer PCMK_XA_ADMIN_EPOCH takes precedence over older PCMK_XA_EPOCH and
     * PCMK_XA_NUM_UPDATES
     */
    set_version_attrs(target, "3", "0", "0");
    assert_apply_patchset(patchset, pcmk_ok, DELETE_VALID_WITHOUT_ID_RESULT);

    /* Newer PCMK_XA_EPOCH takes precedence over older PCMK_XA_NUM_UPDATES,
     * given equal PCMK_XA_ADMIN_EPOCH
     */
    set_version_attrs(target, "2", "5", "0");
    assert_apply_patchset(patchset, pcmk_ok, DELETE_VALID_WITHOUT_ID_RESULT);

    /* Newer PCMK_XA_NUM_UPDATES with equal PCMK_XA_ADMIN_EPOCH and
     * PCMK_XA_EPOCH
     */
    set_version_attrs(target, "2", "4", "7");
    assert_apply_patchset(patchset, pcmk_ok, DELETE_VALID_WITHOUT_ID_RESULT);

    // Valid source version (equal to ORIG_CIB)
    source = pcmk__xe_create(version, PCMK_XE_SOURCE);
    set_version_attrs(source, "2", "4", "6");

    /* Newer PCMK_XA_ADMIN_EPOCH takes precedence over older PCMK_XA_EPOCH and
     * PCMK_XA_NUM_UPDATES
     */
    set_version_attrs(target, "3", "0", "0");
    assert_apply_patchset(patchset, pcmk_ok, DELETE_VALID_WITHOUT_ID_RESULT);

    /* Newer PCMK_XA_EPOCH takes precedence over older PCMK_XA_NUM_UPDATES,
     * given equal PCMK_XA_ADMIN_EPOCH
     */
    set_version_attrs(target, "2", "5", "0");
    assert_apply_patchset(patchset, pcmk_ok, DELETE_VALID_WITHOUT_ID_RESULT);

    /* Newer PCMK_XA_NUM_UPDATES with equal PCMK_XA_ADMIN_EPOCH and
     * PCMK_XA_EPOCH
     */
    set_version_attrs(target, "2", "4", "7");
    assert_apply_patchset(patchset, pcmk_ok, DELETE_VALID_WITHOUT_ID_RESULT);

    pcmk__xml_free(patchset);
}

/*!
 * \internal
 * \brief Apply a patchset with an invalid source or target version
 *
 * Applying a patchset with an invalid (unparsable) source or target version
 * fails with \c -EINVAL and leaves the CIB unchanged.
 *
 * \param[in] state  Ignored
 *
 * \note This does not exhaustively test validity checking for source and target
 *       versions. That would be better suited for a unit test of
 *       \c pcmk__xml_patchset_versions().
 */
static void
invalid_patchset_version(void **state)
{
    xmlNode *patchset = new_patchset("2");
    xmlNode *version = pcmk__xe_create(patchset, PCMK_XE_VERSION);
    xmlNode *source = pcmk__xe_create(version, PCMK_XE_SOURCE);
    xmlNode *target = pcmk__xe_create(version, PCMK_XE_TARGET);

    // ORIG_CIB has versions "2", "4", "6"
    set_version_attrs(source, "2", "4", "6");
    set_version_attrs(target, "2", "4", "7");

    // Simple change lets us verify that the patchset's changes are not applied
    new_delete_change(patchset, OP_DEFAULTS_XPATH);

    // Bad source and good target
    pcmk__xe_set(source, PCMK_XA_NUM_UPDATES, "bad");
    assert_apply_patchset(patchset, -EINVAL, ORIG_CIB);

    // Restore original value
    pcmk__xe_set(source, PCMK_XA_NUM_UPDATES, "6");

    // Good source and bad target
    pcmk__xe_set(target, PCMK_XA_NUM_UPDATES, "bad");
    assert_apply_patchset(patchset, -EINVAL, ORIG_CIB);

    pcmk__xml_free(patchset);
}

/*!
 * \internal
 * \brief Apply a patchset with source version older than the original CIB
 *
 * Applying a patchset whose source version is older than the version in the
 * original CIB (that is, the XML to which the patchset is applied) fails with
 * fails with \c -pcmk_err_old_data and leaves the CIB unchanged.
 *
 * \param[in] state  Ignored
 */
static void
source_older_than_cib(void **state)
{
    xmlNode *patchset = new_patchset("2");
    xmlNode *version = pcmk__xe_create(patchset, PCMK_XE_VERSION);
    xmlNode *source = pcmk__xe_create(version, PCMK_XE_SOURCE);
    xmlNode *target = pcmk__xe_create(version, PCMK_XE_TARGET);

    // ORIG_CIB has versions "2", "4", "6"
    set_version_attrs(source, "2", "4", "6");
    set_version_attrs(target, "2", "4", "7");

    // Simple change lets us verify that the patchset's changes are not applied
    new_delete_change(patchset, OP_DEFAULTS_XPATH);

    // Test with older PCMK_XA_ADMIN_EPOCH and restore original
    pcmk__xe_set(source, PCMK_XA_ADMIN_EPOCH, "1");
    assert_apply_patchset(patchset, -pcmk_err_old_data, ORIG_CIB);
    pcmk__xe_set(source, PCMK_XA_ADMIN_EPOCH, "2");

    // Test with older PCMK_XA_EPOCH and restore original
    pcmk__xe_set(source, PCMK_XA_EPOCH, "3");
    assert_apply_patchset(patchset, -pcmk_err_old_data, ORIG_CIB);
    pcmk__xe_set(source, PCMK_XA_EPOCH, "4");

    // Test with older PCMK_XA_NUM_UPDATES
    pcmk__xe_set(source, PCMK_XA_NUM_UPDATES, "5");
    assert_apply_patchset(patchset, -pcmk_err_old_data, ORIG_CIB);

    pcmk__xml_free(patchset);
}

/*!
 * \internal
 * \brief Apply a patchset with source version newer than the original CIB
 *
 * Applying a patchset whose source version is newer than the version in the
 * original CIB (that is, the XML to which the patchset is applied) fails with
 * fails with \c -pcmk_err_diff_failed and leaves the CIB unchanged.
 *
 * In the tests in this function, the source versions are newer than the
 * original CIB version but still older than the target version. This ensures
 * that errors come from the source being newer than the CIB, rather than from
 * the source being newer than or equal to the target.
 *
 * \param[in] state  Ignored
 */
static void
source_newer_than_cib(void **state)
{
    xmlNode *patchset = new_patchset("2");
    xmlNode *version = pcmk__xe_create(patchset, PCMK_XE_VERSION);
    xmlNode *source = pcmk__xe_create(version, PCMK_XE_SOURCE);
    xmlNode *target = pcmk__xe_create(version, PCMK_XE_TARGET);

    // ORIG_CIB has versions "2", "4", "6"
    set_version_attrs(source, "2", "4", "6");
    set_version_attrs(target, "4", "6", "8");

    // Simple change lets us verify that the patchset's changes are not applied
    new_delete_change(patchset, OP_DEFAULTS_XPATH);

    // Test with newer PCMK_XA_ADMIN_EPOCH and restore original
    pcmk__xe_set(source, PCMK_XA_ADMIN_EPOCH, "3");
    assert_apply_patchset(patchset, -pcmk_err_diff_failed, ORIG_CIB);
    pcmk__xe_set(source, PCMK_XA_ADMIN_EPOCH, "2");

    // Test with newer PCMK_XA_EPOCH and restore original
    pcmk__xe_set(source, PCMK_XA_EPOCH, "5");
    assert_apply_patchset(patchset, -pcmk_err_diff_failed, ORIG_CIB);
    pcmk__xe_set(source, PCMK_XA_EPOCH, "4");

    // Test with newer PCMK_XA_NUM_UPDATES
    pcmk__xe_set(source, PCMK_XA_NUM_UPDATES, "7");
    assert_apply_patchset(patchset, -pcmk_err_diff_failed, ORIG_CIB);

    pcmk__xml_free(patchset);
}

/*!
 * \internal
 * \brief Apply a patchset with target version not newer than source version
 *
 * Applying a patchset whose target version is not newer than its source version
 * fails with \c -pcmk_err_old_data and leaves the CIB unchanged.
 *
 * In the tests in this function, the source version is equal to the original
 * CIB version. This ensures that errors come from the target versions being too
 * old, rather than from the source version not matching the CIB version.
 *
 * \param[in] state  Ignored
 *
 * \todo @FIXME The \c check_patchset_versions() function does not apply
 *       precedence among the version attributes correctly. The order of
 *       precedence is \c PCMK_XA_ADMIN_EPOCH, \c PCMK_XA_EPOCH,
 *       \c PCMK_XA_NUM_UPDATES. If \c PCMK_XA_ADMIN_EPOCH is lower in the
 *       target than in the source, then the target version is lower than the
 *       source version, regardless of the values of \c PCMK_XA_EPOCH and
 *       \c PCMK_XA_NUM_UPDATES. \c check_patchset_versions() incorrectly
 *       treats any higher attribute as meaning the entire version is newer. For
 *       example, it treats "1.5.7" as newer than "2.4.6" and allows a target
 *       and source with these respective versions.
 */
static void
target_not_newer_than_source(void **state)
{
    xmlNode *patchset = new_patchset("2");
    xmlNode *version = pcmk__xe_create(patchset, PCMK_XE_VERSION);
    xmlNode *source = pcmk__xe_create(version, PCMK_XE_SOURCE);
    xmlNode *target = pcmk__xe_create(version, PCMK_XE_TARGET);

    // ORIG_CIB has versions "2", "4", "6"
    set_version_attrs(source, "2", "4", "6");

    // Simple change lets us verify that the patchset's changes are not applied
    new_delete_change(patchset, OP_DEFAULTS_XPATH);

    /* Older PCMK_XA_ADMIN_EPOCH takes precedence over newer PCMK_XA_EPOCH and
     * PCMK_XA_NUM_UPDATES
     */
#if 0
    set_version_attrs(target, "1", "5", "7");
    assert_apply_patchset(patchset, -pcmk_err_old_data, ORIG_CIB);
#endif  // 0

    /* Older PCMK_XA_EPOCH takes precedence over newer PCMK_XA_NUM_UPDATES,
     * given equal PCMK_XA_ADMIN_EPOCH
     */
#if 0
    set_version_attrs(target, "2", "3", "7");
    assert_apply_patchset(patchset, -pcmk_err_old_data, ORIG_CIB);
#endif  // 0

    /* Older PCMK_XA_NUM_UPDATES with equal PCMK_XA_ADMIN_EPOCH and
     * PCMK_XA_EPOCH
     */
    set_version_attrs(target, "2", "4", "5");
    assert_apply_patchset(patchset, -pcmk_err_old_data, ORIG_CIB);

    // All version attributes equal between source and target
    set_version_attrs(target, "2", "4", "6");
    assert_apply_patchset(patchset, -pcmk_err_old_data, ORIG_CIB);

    pcmk__xml_free(patchset);
}

PCMK__UNIT_TEST(pcmk__xml_test_setup_group, pcmk__xml_test_teardown_group,
                cmocka_unit_test(null_cib),
                cmocka_unit_test(null_patchset),
                cmocka_unit_test(empty_patchset),
                cmocka_unit_test(delete_valid_without_id),
                cmocka_unit_test(delete_valid_with_id),
                cmocka_unit_test(delete_ambiguous),
                cmocka_unit_test(invalid_format),
                cmocka_unit_test(valid_source_version),
                cmocka_unit_test(valid_target_version),
                cmocka_unit_test(invalid_patchset_version),
                cmocka_unit_test(source_older_than_cib),
                cmocka_unit_test(source_newer_than_cib),
                cmocka_unit_test(target_not_newer_than_source))
