/*
 * Copyright 2004-2026 the Pacemaker project contributors
 *
 * The version control history for this file may have further details.
 *
 * This source code is licensed under the GNU Lesser General Public License
 * version 2.1 or later (LGPLv2.1+) WITHOUT ANY WARRANTY.
 */

#include <crm_internal.h>

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>                     // uint32_t
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>                   // stat(), S_ISREG, etc.
#include <sys/types.h>

#include <glib.h>                       // gchar, g_*, FALSE, G*, TRUE
#include <libxml/tree.h>                // xmlNode, etc.
#include <libxml/xmlstring.h>           // xmlChar, xmlGetUTF8Char()

#include <crm/crm.h>
#include <crm/common/xml.h>
#include "crmcommon_private.h"

//! libxml2 supports only XML version 1.0, at least as of libxml2-2.12.5
#define XML_VERSION ((const xmlChar *) "1.0")

/*!
 * \internal
 * \brief Get a string representation of an XML element type for logging
 *
 * \param[in] type  XML element type
 *
 * \return String representation of \p type
 */
const char *
pcmk__xml_element_type_text(xmlElementType type)
{
    static const char *const element_type_names[] = {
        [XML_ELEMENT_NODE]       = "element",
        [XML_ATTRIBUTE_NODE]     = "attribute",
        [XML_TEXT_NODE]          = "text",
        [XML_CDATA_SECTION_NODE] = "CDATA section",
        [XML_ENTITY_REF_NODE]    = "entity reference",
        [XML_ENTITY_NODE]        = "entity",
        [XML_PI_NODE]            = "PI",
        [XML_COMMENT_NODE]       = "comment",
        [XML_DOCUMENT_NODE]      = "document",
        [XML_DOCUMENT_TYPE_NODE] = "document type",
        [XML_DOCUMENT_FRAG_NODE] = "document fragment",
        [XML_NOTATION_NODE]      = "notation",
        [XML_HTML_DOCUMENT_NODE] = "HTML document",
        [XML_DTD_NODE]           = "DTD",
        [XML_ELEMENT_DECL]       = "element declaration",
        [XML_ATTRIBUTE_DECL]     = "attribute declaration",
        [XML_ENTITY_DECL]        = "entity declaration",
        [XML_NAMESPACE_DECL]     = "namespace declaration",
        [XML_XINCLUDE_START]     = "XInclude start",
        [XML_XINCLUDE_END]       = "XInclude end",
    };

    // Assumes the numeric values of the indices are in ascending order
    if ((type < XML_ELEMENT_NODE) || (type > XML_XINCLUDE_END)) {
        return "unrecognized type";
    }
    return element_type_names[type];
}

/*!
 * \internal
 * \brief Call a function for each of an XML node's non-text children
 *
 * \param[in,out] xml        XML element
 * \param[in]     fn         Function to call for each attribute (returns
 *                           \c true to continue iterating over children or
 *                           \c false to stop)
 * \param[in,out] user_data  User data argument for \p fn
 *
 * \return \c false if any \p fn call returned \c false, or \c true otherwise
 *
 * \note \p fn may remove its XML node argument.
 */
bool
pcmk__xml_foreach_child(xmlNode *xml, bool (*fn)(xmlNode *, void *),
                        void *user_data)
{
    xmlNode *child = pcmk__xml_first_child(xml);

    pcmk__assert(fn != NULL);

    while (child != NULL) {
        xmlNode *next = pcmk__xml_next(child);

        if (!fn(child, user_data)) {
            return false;
        }

        child = next;
    }

    return true;
}

/*!
 * \internal
 * \brief Call a function for each XML node in a tree (pre-order, depth-first)
 *
 * \param[in,out] xml        XML tree to traverse
 * \param[in]     fn         Function to call for each node (returns \c true to
 *                           continue traversing the tree or \c false to stop)
 * \param[in,out] user_data  Argument to \p fn
 *
 * \return \c false if any \p fn call returned \c false, or \c true otherwise
 *
 * \note This function is recursive.
 * \note \c fn may not free or unlink its XML argument or any of that node's
 *       ancestors. \c fn may unlink the descendants of that node, and it may
 *       free them as long as it also unlinks them.
 */
bool
pcmk__xml_tree_foreach(xmlNode *xml, bool (*fn)(xmlNode *, void *),
                       void *user_data)
{
    pcmk__assert(fn != NULL);

    if (xml == NULL) {
        return true;
    }

    if (!fn(xml, user_data)) {
        return false;
    }

    for (xml = pcmk__xml_first_child(xml); xml != NULL;
         xml = pcmk__xml_next(xml)) {

        if (!pcmk__xml_tree_foreach(xml, fn, user_data)) {
            return false;
        }
    }
    return true;
}

/*!
 * \internal
 * \brief Remove XML nodes for which a given function returns \c true
 *
 * Call a function for each XML node in a tree (pre-order, depth-first). If the
 * function returns true, remove the node. This means to free the entire
 * document if the node is the document root, or to unlink and free the node and
 * its subtree otherwise. ACLs and change tracking are ignored.
 *
 * \param[in,out] xml  XML tree to traverse
 * \param[in]     fn   Function to call for each node (returns \c true to remove
 *                     its argument or \c false to recurse down its argument's
 *                     subtree)
 *
 * \note This function is recursive.
 */
void
pcmk__xml_tree_foreach_remove(xmlNode *xml, bool (*fn)(xmlNode *))
{
    pcmk__assert(fn != NULL);

    if (xml == NULL) {
        return;
    }

    if (fn(xml)) {
        if (xml == xmlDocGetRootElement(xml->doc)) {
            pcmk__xml_free_doc(xml->doc);

        } else {
            pcmk__xml_free_node(xml);
        }

        return;
    }

    xml = pcmk__xml_first_child(xml);

    while (xml != NULL) {
        xmlNode *next = pcmk__xml_next(xml);

        pcmk__xml_tree_foreach_remove(xml, fn);
        xml = next;
    }
}

void
pcmk__xml_set_parent_flags(xmlNode *xml, uint64_t flags)
{
    for (; xml != NULL; xml = xml->parent) {
        xml_node_private_t *nodepriv = xml->_private;

        if (nodepriv != NULL) {
            pcmk__set_xml_flags(nodepriv, flags);
        }
    }
}

/*!
 * \internal
 * \brief Set flags for an XML document
 *
 * \param[in,out] doc    XML document
 * \param[in]     flags  Group of <tt>enum pcmk__xml_flags</tt>
 */
void
pcmk__xml_doc_set_flags(xmlDoc *doc, uint32_t flags)
{
    xml_doc_private_t *docpriv = NULL;

    if (doc == NULL) {
        return;
    }
    docpriv = doc->_private;
    pcmk__set_xml_flags(docpriv, flags);
}

/*!
 * \internal
 * \brief Clear flags for an XML document
 *
 * \param[in,out] doc    XML document
 * \param[in]     flags  Group of <tt>enum pcmk__xml_flags</tt>
 */
void
pcmk__xml_doc_clear_flags(xmlDoc *doc, uint32_t flags)
{
    xml_doc_private_t *docpriv = NULL;

    if (doc == NULL) {
        return;
    }
    docpriv = doc->_private;
    pcmk__clear_xml_flags(docpriv, flags);
}

/*!
 * \internal
 * \brief Check whether the given flags are set for an XML document
 *
 * \param[in] doc    XML document to check
 * \param[in] flags  Group of <tt>enum pcmk__xml_flags</tt>
 *
 * \return \c true if all of \p flags are set for \p doc, or \c false otherwise
 */
bool
pcmk__xml_doc_all_flags_set(const xmlDoc *doc, uint32_t flags)
{
    if (doc != NULL) {
        xml_doc_private_t *docpriv = doc->_private;

        return (docpriv != NULL) && pcmk__all_flags_set(docpriv->flags, flags);
    }
    return false;
}

// Mark document, element, and all element's parents as changed
void
pcmk__mark_xml_node_dirty(xmlNode *xml)
{
    if (xml == NULL) {
        return;
    }
    pcmk__xml_doc_set_flags(xml->doc, pcmk__xf_dirty);
    pcmk__xml_set_parent_flags(xml, pcmk__xf_dirty);
}

/*!
 * \internal
 * \brief Clear flags on an XML node
 *
 * \param[in,out] xml        XML node whose flags to reset
 * \param[in,out] user_data  Ignored
 *
 * \return \c true (to continue traversing the tree)
 *
 * \note This is compatible with \c pcmk__xml_tree_foreach().
 */
bool
pcmk__xml_reset_node_flags(xmlNode *xml, void *user_data)
{
    xml_node_private_t *nodepriv = xml->_private;

    if (nodepriv != NULL) {
        nodepriv->flags = pcmk__xf_none;
    }
    return true;
}

// Free an XML object previously marked as deleted
static void
free_deleted_object(void *data)
{
    if(data) {
        pcmk__deleted_xml_t *deleted_obj = data;

        g_free(deleted_obj->path);
        free(deleted_obj);
    }
}

/*!
 * \internal
 * \brief Allocate and initialize private data for an XML document
 *
 * \param[in,out] doc  XML document
 */
static void
new_doc_private_data(xmlDoc *doc)
{
    xml_doc_private_t *priv = pcmk__assert_alloc(1, sizeof(xml_doc_private_t));

    priv->check = PCMK__XML_DOC_PRIVATE_MAGIC;
    doc->_private = priv;
}

/*!
 * \internal
 * \brief Allocate and initialize private data for a non-document XML node
 *
 * \param[in,out] xml  XML node
 */
static void
new_node_private_data(xmlNode *xml)
{
    const bool tracking = pcmk__xml_doc_all_flags_set(xml->doc,
                                                      pcmk__xf_tracking);
    xml_node_private_t *priv = pcmk__assert_alloc(1,
                                                  sizeof(xml_node_private_t));

    priv->check = PCMK__XML_NODE_PRIVATE_MAGIC;
    xml->_private = priv;

    if (tracking) {
        pcmk__set_xml_flags(priv, pcmk__xf_created);
        pcmk__mark_xml_node_dirty(xml);
    }
}

/*!
 * \internal
 * \brief Allocate and initialize private data for an XML attribute
 *
 * \param[in,out] attr       XML attribute
 * \param[in]     user_data  Ignored
 *
 * \return \c true (to continue iterating)
 *
 * \note This is compatible with \c pcmk__xe_foreach_attr().
 */
static bool
new_attr_private_data(xmlAttr *attr, void *user_data)
{
    new_node_private_data((xmlNode *) attr);
    return true;
}

/*!
 * \internal
 * \brief Allocate and initialize private data for an XML element
 *
 * \param[in,out] xml  XML element
 */
static void
new_element_private_data(xmlNode *xml)
{
    new_node_private_data(xml);
    pcmk__xe_foreach_attr(xml, new_attr_private_data, NULL);
}

/*!
 * \internal
 * \brief Allocate and initialize private data for an XML node
 *
 * \param[in,out] node       XML node whose private data to initialize
 * \param[in]     user_data  Ignored
 *
 * \return \c true (to continue traversing the tree)
 *
 * \note This is compatible with \c pcmk__xml_tree_foreach().
 */
static bool
new_private_data(xmlNode *node, void *user_data)
{
    CRM_CHECK(node != NULL, return true);

    if (node->_private != NULL) {
        return true;
    }

    switch (node->type) {
        case XML_DOCUMENT_NODE:
            new_doc_private_data((xmlDoc *) node);
            return true;

        case XML_ATTRIBUTE_NODE:
        case XML_COMMENT_NODE:
            new_node_private_data(node);
            return true;

        case XML_ELEMENT_NODE:
            new_element_private_data(node);
            return true;

        case XML_TEXT_NODE:
        case XML_DTD_NODE:
        case XML_CDATA_SECTION_NODE:
            return true;

        default:
            CRM_LOG_ASSERT(node->type == XML_ELEMENT_NODE);
            return true;
    }
}

/*!
 * \internal
 * \brief Free and zero all data fields of an XML document's private data
 *
 * This function does not clear the \c check field or free the private data
 * object itself.
 *
 * \param[in,out] docpriv  XML document private data
 */
void
pcmk__xml_reset_doc_private_data(xml_doc_private_t *docpriv)
{
    if (docpriv == NULL) {
        return;
    }

    pcmk__assert(docpriv->check == PCMK__XML_DOC_PRIVATE_MAGIC);

    docpriv->flags = pcmk__xf_none;

    g_clear_pointer(&docpriv->acl_user, free);
    g_clear_pointer(&docpriv->acls, pcmk__free_acls);

    g_list_free_full(docpriv->deleted_objs, free_deleted_object);
    docpriv->deleted_objs = NULL;
}

/*!
 * \internal
 * \brief Free and clear private data for an XML document
 *
 * \param[in,out] doc  XML document
 */
static void
free_doc_private_data(xmlDoc *doc)
{
    pcmk__xml_reset_doc_private_data(doc->_private);
    g_clear_pointer(&doc->_private, free);
}

/*!
 * \internal
 * \brief Free and clear private data for a non-document XML node
 *
 * \param[in,out] xml  XML node
 */
static void
free_node_private_data(xmlNode *xml)
{
    xml_node_private_t *nodepriv = xml->_private;

    pcmk__assert(nodepriv->check == PCMK__XML_NODE_PRIVATE_MAGIC);

    g_clear_pointer(&xml->_private, free);
}

/*!
 * \internal
 * \brief Free and clear private data for an XML attribute
 *
 * \param[in,out] attr       XML attribute
 * \param[in]     user_data  Ignored
 *
 * \return \c true (to continue iterating)
 *
 * \note This is compatible with \c pcmk__xe_foreach_attr().
 */
static bool
free_attr_private_data(xmlAttr *xml, void *user_data)
{
    free_node_private_data((xmlNode *) xml);
    return true;
}

/*!
 * \internal
 * \brief Free and clear private data for an XML element and its attributes
 *
 * \param[in,out] xml  XML element
 */
static void
free_element_private_data(xmlNode *xml)
{
    free_node_private_data(xml);
    pcmk__xe_foreach_attr(xml, free_attr_private_data, NULL);
}

/*!
 * \internal
 * \brief Free private data for an XML node
 *
 * \param[in,out] node       XML node whose private data to free
 * \param[in]     user_data  Ignored
 *
 * \return \c true (to continue traversing the tree)
 *
 * \note This is compatible with \c pcmk__xml_tree_foreach().
 */
static bool
free_private_data(xmlNode *node, void *user_data)
{
    CRM_CHECK(node != NULL, return true);

    if (node->_private == NULL) {
        return true;
    }

    switch (node->type) {
        case XML_DOCUMENT_NODE:
            free_doc_private_data((xmlDoc *) node);
            return true;

        case XML_ELEMENT_NODE:
            free_element_private_data(node);
            return true;

        default:
            free_node_private_data(node);
            return true;
    }
}

/*!
 * \internal
 * \brief Allocate and initialize private data recursively for an XML tree
 *
 * \param[in,out] node  XML node whose private data to initialize
 */
void
pcmk__xml_new_private_data(xmlNode *xml)
{
    pcmk__xml_tree_foreach(xml, new_private_data, NULL);
}

/*!
 * \internal
 * \brief Free private data recursively for an XML tree
 *
 * \param[in,out] node  XML node whose private data to free
 */
void
pcmk__xml_free_private_data(xmlNode *xml)
{
    pcmk__xml_tree_foreach(xml, free_private_data, NULL);
}

/*!
 * \internal
 * \brief Return ordinal position of an XML node among its siblings
 *
 * \param[in] xml            XML node to check
 * \param[in] ignore_if_set  Don't count siblings with this flag set
 *
 * \return Ordinal position of \p xml (starting with 0)
 */
int
pcmk__xml_position(const xmlNode *xml, enum pcmk__xml_flags ignore_if_set)
{
    int position = 0;

    for (const xmlNode *cIter = xml; cIter->prev; cIter = cIter->prev) {
        xml_node_private_t *nodepriv = ((xmlNode*)cIter->prev)->_private;

        /* This can be called via xml_create_patchset's call chain, with XML
         * created outside of Pacemaker. In that case, nodepriv may be NULL.
         */
        if ((nodepriv == NULL)
            || !pcmk__is_set(nodepriv->flags, ignore_if_set)) {

            position++;
        }
    }

    return position;
}

/*!
 * \internal
 * \brief Create a new XML document
 *
 * \return Newly allocated XML document (guaranteed not to be \c NULL)
 *
 * \note The caller is responsible for freeing the return value using
 *       \c pcmk__xml_free_doc().
 */
xmlDoc *
pcmk__xml_new_doc(void)
{
    xmlDoc *doc = xmlNewDoc(XML_VERSION);

    pcmk__mem_assert(doc);
    pcmk__xml_new_private_data((xmlNode *) doc);
    return doc;
}

/*!
 * \internal
 * \brief Free a new XML document
 *
 * \param[in,out] doc  XML document to free
 */
void
pcmk__xml_free_doc(xmlDoc *doc)
{
    if (doc != NULL) {
        pcmk__xml_free_private_data((xmlNode *) doc);
        xmlFreeDoc(doc);
    }
}

/*!
 * \internal
 * \brief Check whether the first character of a string is an XML NameStartChar
 *
 * See https://www.w3.org/TR/xml/#NT-NameStartChar.
 *
 * This is almost identical to libxml2's \c xmlIsDocNameStartChar(), but they
 * don't expose it as part of the public API.
 *
 * \param[in]  utf8  UTF-8 encoded string
 * \param[out] len   If not \c NULL, where to store size in bytes of first
 *                   character in \p utf8
 *
 * \return \c true if \p utf8 begins with a valid XML NameStartChar, or \c false
 *         otherwise
 */
bool
pcmk__xml_is_name_start_char(const char *utf8, int *len)
{
    int c = 0;
    int local_len = 0;

    if (len == NULL) {
        len = &local_len;
    }

    /* xmlGetUTF8Char() abuses the len argument. At call time, it must be set to
     * "the minimum number of bytes present in the sequence... to assure the
     * next character is completely contained within the sequence." It's similar
     * to the "n" in the strn*() functions. However, this doesn't make any sense
     * for null-terminated strings, and there's no value that indicates "keep
     * going until '\0'." So we set it to 4, the max number of bytes in a UTF-8
     * character.
     *
     * At return, it's set to the actual number of bytes in the char, or 0 on
     * error.
     */
    *len = 4;

    // Note: xmlGetUTF8Char() assumes a 32-bit int
    c = xmlGetUTF8Char((const xmlChar *) utf8, len);
    if (c < 0) {
        GString *buf = g_string_sized_new(32);

        for (int i = 0; (i < 4) && (utf8[i] != '\0'); i++) {
            g_string_append_printf(buf, " 0x%.2X", utf8[i]);
        }
        pcmk__info("Invalid UTF-8 character (bytes:%s)",
                   (pcmk__str_empty(buf->str)? " <none>" : buf->str));
        g_string_free(buf, TRUE);
        return false;
    }

    return (c == '_')
           || (c == ':')
           || ((c >= 'a') && (c <= 'z'))
           || ((c >= 'A') && (c <= 'Z'))
           || ((c >= 0xC0) && (c <= 0xD6))
           || ((c >= 0xD8) && (c <= 0xF6))
           || ((c >= 0xF8) && (c <= 0x2FF))
           || ((c >= 0x370) && (c <= 0x37D))
           || ((c >= 0x37F) && (c <= 0x1FFF))
           || ((c >= 0x200C) && (c <= 0x200D))
           || ((c >= 0x2070) && (c <= 0x218F))
           || ((c >= 0x2C00) && (c <= 0x2FEF))
           || ((c >= 0x3001) && (c <= 0xD7FF))
           || ((c >= 0xF900) && (c <= 0xFDCF))
           || ((c >= 0xFDF0) && (c <= 0xFFFD))
           || ((c >= 0x10000) && (c <= 0xEFFFF));
}

/*!
 * \internal
 * \brief Check whether the first character of a string is an XML NameChar
 *
 * See https://www.w3.org/TR/xml/#NT-NameChar.
 *
 * This is almost identical to libxml2's \c xmlIsDocNameChar(), but they don't
 * expose it as part of the public API.
 *
 * \param[in]  utf8  UTF-8 encoded string
 * \param[out] len   If not \c NULL, where to store size in bytes of first
 *                   character in \p utf8
 *
 * \return \c true if \p utf8 begins with a valid XML NameChar, or \c false
 *         otherwise
 */
bool
pcmk__xml_is_name_char(const char *utf8, int *len)
{
    int c = 0;
    int local_len = 0;

    if (len == NULL) {
        len = &local_len;
    }

    // See comment regarding len in pcmk__xml_is_name_start_char()
    *len = 4;

    // Note: xmlGetUTF8Char() assumes a 32-bit int
    c = xmlGetUTF8Char((const xmlChar *) utf8, len);
    if (c < 0) {
        GString *buf = g_string_sized_new(32);

        for (int i = 0; (i < 4) && (utf8[i] != '\0'); i++) {
            g_string_append_printf(buf, " 0x%.2X", utf8[i]);
        }
        pcmk__info("Invalid UTF-8 character (bytes:%s)",
                   (pcmk__str_empty(buf->str)? " <none>" : buf->str));
        g_string_free(buf, TRUE);
        return false;
    }

    return ((c >= 'a') && (c <= 'z'))
           || ((c >= 'A') && (c <= 'Z'))
           || ((c >= '0') && (c <= '9'))
           || (c == '_')
           || (c == ':')
           || (c == '-')
           || (c == '.')
           || (c == 0xB7)
           || ((c >= 0xC0) && (c <= 0xD6))
           || ((c >= 0xD8) && (c <= 0xF6))
           || ((c >= 0xF8) && (c <= 0x2FF))
           || ((c >= 0x300) && (c <= 0x36F))
           || ((c >= 0x370) && (c <= 0x37D))
           || ((c >= 0x37F) && (c <= 0x1FFF))
           || ((c >= 0x200C) && (c <= 0x200D))
           || ((c >= 0x203F) && (c <= 0x2040))
           || ((c >= 0x2070) && (c <= 0x218F))
           || ((c >= 0x2C00) && (c <= 0x2FEF))
           || ((c >= 0x3001) && (c <= 0xD7FF))
           || ((c >= 0xF900) && (c <= 0xFDCF))
           || ((c >= 0xFDF0) && (c <= 0xFFFD))
           || ((c >= 0x10000) && (c <= 0xEFFFF));
}

/*!
 * \internal
 * \brief Sanitize a string so it is usable as an XML ID
 *
 * An ID must match the Name production as defined here:
 * https://www.w3.org/TR/xml/#NT-Name.
 *
 * Convert an invalid start character to \c '_'. Convert an invalid character
 * after the start character to \c '.'.
 *
 * \param[in,out] id  String to sanitize
 */
void
pcmk__xml_sanitize_id(char *id)
{
    bool valid = true;
    int len = 0;

    // If id is empty or NULL, there's no way to make it a valid XML ID
    pcmk__assert(!pcmk__str_empty(id));

    /* @TODO Suppose there are two strings and each has an invalid ID character
     * in the same position. The strings are otherwise identical. Both strings
     * will be sanitized to the same valid ID, which is incorrect.
     *
     * The caller is responsible for ensuring the sanitized ID does not already
     * exist in a given XML document before using it, if uniqueness is desired.
     */
    valid = pcmk__xml_is_name_start_char(id, &len);
    CRM_CHECK(len > 0, return); // UTF-8 encoding error
    if (!valid) {
        *id = '_';
        for (int i = 1; i < len; i++) {
            id[i] = '.';
        }
    }

    for (id += len; *id != '\0'; id += len) {
        valid = pcmk__xml_is_name_char(id, &len);
        CRM_CHECK(len > 0, return); // UTF-8 encoding error
        if (!valid) {
            for (int i = 0; i < len; i++) {
                id[i] = '.';
            }
        }
    }
}

/*!
 * \internal
 * \brief Free an XML tree without ACL checks or change tracking
 *
 * \param[in,out] xml  XML node to free
 */
void
pcmk__xml_free_node(xmlNode *xml)
{
    pcmk__xml_free_private_data(xml);
    xmlUnlinkNode(xml);
    xmlFreeNode(xml);
}

/*!
 * \internal
 * \brief Free an XML tree if ACLs allow; track deletion if tracking is enabled
 *
 * If \p node is the root of its document, free the entire document.
 *
 * \param[in,out] node      XML node to free
 * \param[in]     position  Position of \p node among its siblings for change
 *                          tracking (negative to calculate automatically if
 *                          needed)
 *
 * \return Standard Pacemaker return code
 */
int
pcmk__xml_free_position(xmlNode *node, int position)
{
    xmlDoc *doc = NULL;
    xml_node_private_t *nodepriv = NULL;
    xml_doc_private_t *docpriv = NULL;
    GString *xpath = NULL;

    if (node == NULL) {
        return pcmk_rc_ok;
    }
    doc = node->doc;
    nodepriv = node->_private;

    if ((doc != NULL) && (xmlDocGetRootElement(doc) == node)) {
        /* @TODO Should we check ACLs first? Otherwise it seems like we could
         * free the root element without write permission.
         */
        pcmk__xml_free_doc(doc);
        return pcmk_rc_ok;
    }

    if (!pcmk__check_acl(node, NULL, pcmk__xf_acl_write)) {
        pcmk__if_tracing(
            {
                GString *xpath = pcmk__element_xpath(node);

                qb_log(LOG_TRACE, "Cannot remove %s %x", xpath->str,
                       nodepriv->flags);
                g_string_free(xpath, TRUE);
            },
            {}
        );
        return EACCES;
    }

    if (!pcmk__xml_doc_all_flags_set(node->doc, pcmk__xf_tracking)
        || pcmk__is_set(nodepriv->flags, pcmk__xf_created)) {
        pcmk__xml_free_node(node);
        return pcmk_rc_ok;
    }

    pcmk__assert(doc != NULL);

    docpriv = doc->_private;
    xpath = pcmk__element_xpath(node);

    if (xpath != NULL) {
        pcmk__deleted_xml_t *deleted_obj = NULL;

        pcmk__trace("Deleting %s %p from %p", xpath->str, node, doc);

        deleted_obj = pcmk__assert_alloc(1, sizeof(pcmk__deleted_xml_t));
        deleted_obj->path = g_string_free(xpath, FALSE);
        deleted_obj->position = -1;

        // Record the position only for XML comments for now
        if (node->type == XML_COMMENT_NODE) {
            if (position >= 0) {
                deleted_obj->position = position;

            } else {
                deleted_obj->position = pcmk__xml_position(node, pcmk__xf_skip);
            }
        }

        docpriv->deleted_objs = g_list_append(docpriv->deleted_objs,
                                              deleted_obj);
        pcmk__xml_doc_set_flags(node->doc, pcmk__xf_dirty);
    }

    pcmk__xml_free_node(node);
    return pcmk_rc_ok;
}

/*!
 * \internal
 * \brief Free an XML tree if ACLs allow; track deletion if tracking is enabled
 *
 * If \p xml is the root of its document, free the entire document.
 *
 * \param[in,out] xml  XML node to free
 */
void
pcmk__xml_free(xmlNode *xml)
{
    pcmk__xml_free_position(xml, -1);
}

/*!
 * \internal
 * \brief Make a deep copy of an XML node under a given parent
 *
 * \param[in,out] parent  XML element that will be the copy's parent (\c NULL
 *                        to create a new XML document with the copy as root)
 * \param[in]     src     XML node to copy
 *
 * \return Deep copy of \p src, or \c NULL if \p src is \c NULL
 */
xmlNode *
pcmk__xml_copy(xmlNode *parent, xmlNode *src)
{
    xmlNode *copy = NULL;

    if (src == NULL) {
        return NULL;
    }

    if (parent == NULL) {
        xmlDoc *doc = NULL;

        // The copy will be the root element of a new document
        pcmk__assert(src->type == XML_ELEMENT_NODE);

        doc = pcmk__xml_new_doc();
        copy = xmlDocCopyNode(src, doc, 1);
        pcmk__mem_assert(copy);

        xmlDocSetRootElement(doc, copy);

    } else {
        copy = xmlDocCopyNode(src, parent->doc, 1);
        pcmk__mem_assert(copy);

        xmlAddChild(parent, copy);
    }

    pcmk__xml_new_private_data(copy);
    return copy;
}

/*!
 * \internal
 * \brief Replace one XML node with a copy of another XML node
 *
 * This function handles change tracking and applies ACLs.
 *
 * \param[in,out] old  XML node to replace
 * \param[in]     new  XML node to copy as replacement for \p old
 *
 * \return Copy of \p new that replaced \p old
 *
 * \note This frees \p old.
 * \note The caller is responsible for freeing the return value using
 *       \c pcmk__xml_free() (but note that it may be part of a larger XML
 *       tree).
 */
xmlNode *
pcmk__xml_replace_with_copy(xmlNode *old, xmlNode *new)
{
    xmlNode *new_copy = NULL;

    pcmk__assert((old != NULL) && (new != NULL));

    /* Pass old to pcmk__xml_copy() so that new_copy gets created within the
     * same doc. But old won't remain its parent.
     */
    new_copy = pcmk__xml_copy(old, new);
    old = xmlReplaceNode(old, new_copy);

    // old == NULL means memory allocation error
    pcmk__assert(old != NULL);

    // May be unnecessary but avoids slight changes to some test outputs
    pcmk__xml_tree_foreach(new_copy, pcmk__xml_reset_node_flags, NULL);

    if (pcmk__xml_doc_all_flags_set(new_copy->doc, pcmk__xf_tracking)) {
        // Replaced sections may have included relevant ACLs
        pcmk__apply_acls(new_copy->doc);
    }
    pcmk__xml_mark_changes(old, new_copy);
    pcmk__xml_free_node(old);

    return new_copy;
}

/*!
 * \internal
 * \brief Remove XML text nodes from specified XML and all its children
 *
 * \param[in,out] xml  XML to strip text from
 */
void
pcmk__strip_xml_text(xmlNode *xml)
{
    xmlNode *iter = xml->children;

    while (iter) {
        xmlNode *next = iter->next;

        switch (iter->type) {
            case XML_TEXT_NODE:
                pcmk__xml_free_node(iter);
                break;

            case XML_ELEMENT_NODE:
                /* Search it */
                pcmk__strip_xml_text(iter);
                break;

            default:
                /* Leave it */
                break;
        }

        iter = next;
    }
}

/*!
 * \internal
 * \brief Function for appending an XML-escaped character to a buffer
 */
typedef void (*append_xml_escaped_fn_t)(char, GString *);

/*!
 * \internal
 * \brief Append an XML-escaped character to a buffer (text escaping)
 *
 * This appends an escaped character in \c pcmk__xml_escape_text mode.
 *
 * \param[in]     current_char  Character to escape
 * \param[in,out] buffer        Buffer
 *
 * \c This is an append_xml_escaped_fn_t.
 */
static void
append_xml_escaped_char_text(char current_char, GString *buffer)
{
    switch (current_char) {
        case '<':
            g_string_append(buffer, PCMK__XML_ENTITY_LT);
            return;

        case '>':
            g_string_append(buffer, PCMK__XML_ENTITY_GT);
            return;

        case '&':
            g_string_append(buffer, PCMK__XML_ENTITY_AMP);
            return;

        case '\n':
        case '\t':
            g_string_append_c(buffer, current_char);
            return;

        default:
            if (g_ascii_iscntrl(current_char)) {
                g_string_append_printf(buffer, "&#x%.2X;", current_char);
            } else {
                g_string_append_c(buffer, current_char);
            }
            return;
    }
}

/*!
 * \internal
 * \brief Append an XML-escaped character to a buffer (attribute escaping)
 *
 * This appends an escaped character in \c pcmk__xml_escape_attr mode.
 *
 * \param[in]     current_char  Character to escape
 * \param[in,out] buffer        Buffer
 *
 * \c This is an append_xml_escaped_fn_t.
 */
static void
append_xml_escaped_char_attr(char current_char, GString *buffer)
{
    switch (current_char) {
        case '<':
            g_string_append(buffer, PCMK__XML_ENTITY_LT);
            return;

        case '>':
            g_string_append(buffer, PCMK__XML_ENTITY_GT);
            return;

        case '&':
            g_string_append(buffer, PCMK__XML_ENTITY_AMP);
            return;

        case '"':
            g_string_append(buffer, PCMK__XML_ENTITY_QUOT);
            return;

        default:
            if (g_ascii_iscntrl(current_char)) {
                g_string_append_printf(buffer, "&#x%.2X;", current_char);
            } else {
                g_string_append_c(buffer, current_char);
            }
            return;
    }
}

/*!
 * \internal
 * \brief Append an XML-escaped character to a buffer (pretty escaping)
 *
 * This appends an escaped character in \c pcmk__xml_escape_attr_pretty mode.
 *
 * \param[in]     current_char  Character to escape
 * \param[in,out] buffer        Buffer
 *
 * \c This is an append_xml_escaped_fn_t.
 */
static void
append_xml_escaped_char_pretty(char current_char, GString *buffer)
{
    switch (current_char) {
        case '"':
            g_string_append(buffer, "\\\"");
            return;

        case '\n':
            g_string_append(buffer, "\\n");
            return;

        case '\r':
            g_string_append(buffer, "\\r");
            return;

        case '\t':
            g_string_append(buffer, "\\t");
            return;

        default:
            g_string_append_c(buffer, current_char);
            return;
    }
}

/*!
 * \internal
 * \brief Replace special characters with their XML escape sequences
 *
 * \param[in] text  Text to escape
 * \param[in] type  Type of escaping
 *
 * \return Newly allocated string equivalent to \p text but with special
 *         characters replaced with XML escape sequences (or \c NULL if \p text
 *         is \c NULL). If \p text is not \c NULL, the return value is
 *         guaranteed not to be \c NULL.
 *
 * \note There are libxml functions that purport to do this:
 *       \c xmlEncodeEntitiesReentrant() and \c xmlEncodeSpecialChars().
 *       However, their escaping is incomplete. See:
 *       https://discourse.gnome.org/t/intended-use-of-xmlencodeentitiesreentrant-vs-xmlencodespecialchars/19252
 * \note The caller is responsible for freeing the return value using
 *       \c g_free().
 */
gchar *
pcmk__xml_escape(const char *text, enum pcmk__xml_escape_type type)
{
    static const append_xml_escaped_fn_t append_xml_escaped_fns[] = {
        [pcmk__xml_escape_text] = append_xml_escaped_char_text,
        [pcmk__xml_escape_attr] = append_xml_escaped_char_attr,
        [pcmk__xml_escape_attr_pretty] = append_xml_escaped_char_pretty,
    };

    append_xml_escaped_fn_t append_char_fn = NULL;
    GString *copy = NULL;

    pcmk__assert((type >= 0) && (type < G_N_ELEMENTS(append_xml_escaped_fns)));

    append_char_fn = append_xml_escaped_fns[type];
    pcmk__assert(append_char_fn != NULL);

    if (text == NULL) {
        return NULL;
    }

    copy = g_string_sized_new(strlen(text));

    while (*text != '\0') {
        // Don't escape any non-ASCII characters
        if ((*text & 0x80) != 0) {
            /* Find the next character from its continuation bytes rather than
             * with g_utf8_next_char(), which takes the character's length from
             * the lead byte alone. The text may never have been validated as
             * UTF-8 (a resource agent's exit reason, for example), and for a
             * truncated or invalid character the length claimed by the lead
             * byte would take us past the terminator, or over bytes that still
             * need escaping.
             */
            size_t bytes = g_utf8_find_next_char(text, NULL) - text;

            g_string_append_len(copy, text, bytes);
            text += bytes;
            continue;
        }

        append_char_fn(*text, copy);
        text = g_utf8_next_char(text);
    }

    return g_string_free(copy, FALSE);
}

char *
pcmk__xml_artefact_root(enum pcmk__xml_artefact_ns ns)
{
    static const char *base = NULL;
    char *ret = NULL;

    if (base == NULL) {
        base = pcmk__env_option(PCMK__ENV_SCHEMA_DIRECTORY);
    }
    if (pcmk__str_empty(base)) {
        base = PCMK_SCHEMA_DIR;
    }

    switch (ns) {
        case pcmk__xml_artefact_ns_legacy_rng:
        case pcmk__xml_artefact_ns_legacy_xslt:
            ret = strdup(base);
            break;
        case pcmk__xml_artefact_ns_base_rng:
        case pcmk__xml_artefact_ns_base_xslt:
            ret = pcmk__assert_asprintf("%s/base", base);
            break;
        default:
            pcmk__err("XML artefact family specified as %u not recognized", ns);
    }
    return ret;
}

static char *
find_artefact(enum pcmk__xml_artefact_ns ns, const char *path, const char *filespec)
{
    char *ret = NULL;

    switch (ns) {
        case pcmk__xml_artefact_ns_legacy_rng:
        case pcmk__xml_artefact_ns_base_rng:
            if (g_str_has_suffix(filespec, ".rng")) {
                ret = pcmk__assert_asprintf("%s/%s", path, filespec);
            } else {
                ret = pcmk__assert_asprintf("%s/%s.rng", path, filespec);
            }
            break;
        case pcmk__xml_artefact_ns_legacy_xslt:
        case pcmk__xml_artefact_ns_base_xslt:
            if (g_str_has_suffix(filespec, ".xsl")) {
                ret = pcmk__assert_asprintf("%s/%s", path, filespec);
            } else {
                ret = pcmk__assert_asprintf("%s/%s.xsl", path, filespec);
            }
            break;
        default:
            pcmk__err("XML artefact family specified as %u not recognized", ns);
    }

    return ret;
}

char *
pcmk__xml_artefact_path(enum pcmk__xml_artefact_ns ns, const char *filespec)
{
    struct stat sb;
    char *base = pcmk__xml_artefact_root(ns);
    char *ret = NULL;

    ret = find_artefact(ns, base, filespec);
    free(base);

    if (stat(ret, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        const char *remote_schema_dir = pcmk__remote_schema_dir();

        free(ret);
        ret = find_artefact(ns, remote_schema_dir, filespec);
    }

    return ret;
}

// Deprecated functions kept only for backward API compatibility
// LCOV_EXCL_START

#include <libxml/parser.h>              // xmlCleanupParser()

#include <crm/common/xml_compat.h>

xmlNode *
copy_xml(xmlNode *src)
{
    xmlDoc *doc = pcmk__xml_new_doc();
    xmlNode *copy = NULL;

    copy = xmlDocCopyNode(src, doc, 1);
    pcmk__mem_assert(copy);

    xmlDocSetRootElement(doc, copy);
    pcmk__xml_new_private_data(copy);
    return copy;
}

void
crm_xml_init(void)
{
    pcmk__schema_init();
}

void
crm_xml_cleanup(void)
{
    pcmk__schema_cleanup();
    xmlCleanupParser();
}

void
pcmk_free_xml_subtree(xmlNode *xml)
{
    pcmk__xml_free_node(xml);
}

void
free_xml(xmlNode *child)
{
    pcmk__xml_free(child);
}

void
crm_xml_sanitize_id(char *id)
{
    char *c;

    for (c = id; *c; ++c) {
        switch (*c) {
            case ':':
            case '#':
                *c = '.';
        }
    }
}

bool
xml_tracking_changes(xmlNode *xml)
{
    return (xml != NULL)
           && pcmk__xml_doc_all_flags_set(xml->doc, pcmk__xf_tracking);
}

bool
xml_document_dirty(xmlNode *xml)
{
    return (xml != NULL)
           && pcmk__xml_doc_all_flags_set(xml->doc, pcmk__xf_dirty);
}

void
xml_accept_changes(xmlNode *xml)
{
    if (xml != NULL) {
        pcmk__xml_commit_changes(xml->doc);
    }
}

void
xml_track_changes(xmlNode *xml, const char *user, xmlNode *acl_source,
                  bool enforce_acls)
{
    if (xml == NULL) {
        return;
    }

    pcmk__xml_commit_changes(xml->doc);
    pcmk__trace("Tracking changes%s to %p", (enforce_acls? " with ACLs" : ""),
                xml);
    pcmk__xml_doc_set_flags(xml->doc, pcmk__xf_tracking);
    if (enforce_acls) {
        if (acl_source == NULL) {
            acl_source = xml;
        }
        pcmk__enable_acls(acl_source->doc, xml->doc, user);
    }
}

void
xml_calculate_changes(xmlNode *old_xml, xmlNode *new_xml)
{
    CRM_CHECK((old_xml != NULL) && (new_xml != NULL)
              && pcmk__xe_is(old_xml, (const char *) new_xml->name)
              && pcmk__str_eq(pcmk__xe_id(old_xml), pcmk__xe_id(new_xml),
                              pcmk__str_none),
              return);

    if (!pcmk__xml_doc_all_flags_set(new_xml->doc, pcmk__xf_tracking)) {
        // Ensure tracking has a clean start (pcmk__xml_mark_changes() enables)
        pcmk__xml_commit_changes(new_xml->doc);
    }

    pcmk__xml_mark_changes(old_xml, new_xml);
}

void
xml_calculate_significant_changes(xmlNode *old_xml, xmlNode *new_xml)
{
    CRM_CHECK((old_xml != NULL) && (new_xml != NULL)
              && pcmk__xe_is(old_xml, (const char *) new_xml->name)
              && pcmk__str_eq(pcmk__xe_id(old_xml), pcmk__xe_id(new_xml),
                              pcmk__str_none),
              return);

    /* BUG: If pcmk__xf_tracking is not set for new_xml when this function is
     * called, then we unset pcmk__xf_ignore_attr_pos via
     * pcmk__xml_commit_changes(). Since this function is about to be
     * deprecated, it's not worth fixing this and changing the user-facing
     * behavior.
     */
    pcmk__xml_doc_set_flags(new_xml->doc, pcmk__xf_ignore_attr_pos);

    if (!pcmk__xml_doc_all_flags_set(new_xml->doc, pcmk__xf_tracking)) {
        // Ensure tracking has a clean start (pcmk__xml_mark_changes() enables)
        pcmk__xml_commit_changes(new_xml->doc);
    }

    pcmk__xml_mark_changes(old_xml, new_xml);
}

// LCOV_EXCL_STOP
// End deprecated API
