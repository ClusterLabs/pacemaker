/*
 * Copyright 2009-2026 the Pacemaker project contributors
 *
 * The version control history for this file may have further details.
 *
 * This source code is licensed under the GNU General Public License version 2
 * or later (GPLv2+) WITHOUT ANY WARRANTY.
 */

#include <crm_internal.h>

#include <errno.h>                  // EIO
#include <stdbool.h>                // true
#include <stddef.h>                 // NULL
#include <stdint.h>                 // uint32_t
#include <stdlib.h>                 // atexit

#include <glib.h>
#include <libxml/tree.h>            // xmlNode
#include <qb/qblog.h>               // QB_XS

#include <crm/common/internal.h>
#include <crm/common/ipc.h>         // crm_ipc_*
#include <crm/common/logging.h>     // CRM_CHECK, CRM_LOG_ASSERT, crm_log_*, crm_exit
#include <crm/common/mainloop.h>    // mainloop_add_signal
#include <crm/common/results.h>     // CRM_EX_*, pcmk_rc_*
#include <crm/fencing/internal.h>   // STONITH_OP_*
#include <crm/stonith-ng.h>         // st_opt_*

#include "pacemaker-fenced.h"

#define SUMMARY "daemon for executing fencing devices in a Pacemaker cluster"

static pcmk__daemon_ipc_fns_t ipc_fns = {
    .already_running = pcmk__generic_ipc_running,
    .cleanup = pcmk__daemon_ipc_cleanup,
    .dispatch = fenced_ipc_dispatch,
    .init = pcmk__daemon_ipc_init,
};

pcmk__daemon_t fenced = {
    .type = pcmk_ipc_fenced,
    .ec = CRM_EX_OK,
    .priority = QB_LOOP_HIGH,
    .op = PCMK__XA_ST_OP,
    .ipc_fns = &ipc_fns,
};

// @TODO This should be unsigned int
long long fencing_watchdog_timeout_ms = 0;

GList *stonith_watchdog_targets = NULL;

static pcmk__output_t *out = NULL;
static gchar **processed_args = NULL;
static GOptionContext *context = NULL;
static gchar **log_files = NULL;
static gchar *cib_filename = NULL;

void
do_local_reply(const xmlNode *notify_src, pcmk__client_t *client,
               int call_options)
{
    /* send callback to originating child */
    int local_rc = pcmk_rc_ok;
    int rid = 0;
    uint32_t ipc_flags = crm_ipc_server_event;

    if (pcmk__is_set(call_options, st_opt_sync_call)) {
        CRM_LOG_ASSERT(client->request_id);
        rid = client->request_id;
        client->request_id = 0;
        ipc_flags = crm_ipc_flags_none;
    }

    local_rc = pcmk__ipc_send_xml(client, rid, notify_src, ipc_flags);
    if (local_rc == pcmk_rc_ok) {
        pcmk__trace("Sent response %d to client %s", rid,
                    pcmk__client_name(client));
    } else {
        pcmk__warn("%synchronous reply to client %s failed: %s",
                   (pcmk__is_set(call_options, st_opt_sync_call)? "S" : "As"),
                   pcmk__client_name(client), pcmk_rc_str(local_rc));
    }
}

/*!
 * \internal
 * \brief Parse a fencer client notification type string to a flag
 *
 * \param[in] type  Notification type string
 *
 * \return Flag corresponding to \p type, or \c fenced_nf_none if none exists
 */
enum fenced_notify_flags
fenced_parse_notify_flag(const char *type)
{
    if (pcmk__str_eq(type, PCMK__VALUE_ST_NOTIFY_FENCE, pcmk__str_none)) {
        return fenced_nf_fence_result;
    }
    if (pcmk__str_eq(type, STONITH_OP_DEVICE_ADD, pcmk__str_none)) {
        return fenced_nf_device_registered;
    }
    if (pcmk__str_eq(type, STONITH_OP_DEVICE_DEL, pcmk__str_none)) {
        return fenced_nf_device_removed;
    }
    if (pcmk__str_eq(type, PCMK__VALUE_ST_NOTIFY_HISTORY, pcmk__str_none)) {
        return fenced_nf_history_changed;
    }
    if (pcmk__str_eq(type, PCMK__VALUE_ST_NOTIFY_HISTORY_SYNCED,
                     pcmk__str_none)) {
        return fenced_nf_history_synced;
    }
    return fenced_nf_none;
}

static void
stonith_notify_client(void *key, void *value, void *user_data)
{
    const xmlNode *update_msg = user_data;
    pcmk__client_t *client = value;
    const char *type = NULL;

    CRM_CHECK(client != NULL, return);
    CRM_CHECK(update_msg != NULL, return);

    type = pcmk__xe_get(update_msg, PCMK__XA_SUBT);
    CRM_CHECK(type != NULL, pcmk__log_xml_err(update_msg, "notify"); return);

    if (client->ipcs == NULL) {
        pcmk__trace("Skipping client with NULL channel");
        return;
    }

    if (pcmk__is_set(client->flags, fenced_parse_notify_flag(type))) {
        int rc = pcmk__ipc_send_xml(client, 0, update_msg,
                                    crm_ipc_server_event);

        if (rc != pcmk_rc_ok) {
            pcmk__warn("%s notification of client %s failed: %s "
                       QB_XS " id=%.8s rc=%d",
                       type, pcmk__client_name(client), pcmk_rc_str(rc),
                       client->id, rc);
        } else {
            pcmk__trace("Sent %s notification to client %s", type,
                        pcmk__client_name(client));
        }
    }
}

void
do_stonith_async_timeout_update(const char *client_id, const char *call_id, int timeout)
{
    pcmk__client_t *client = NULL;
    xmlNode *notify_data = NULL;

    if (!timeout || !call_id || !client_id) {
        return;
    }

    client = pcmk__find_client_by_id(client_id);
    if (!client) {
        return;
    }

    notify_data = pcmk__xe_create(NULL, PCMK__XE_ST_ASYNC_TIMEOUT_VALUE);
    pcmk__xe_set(notify_data, PCMK__XA_T, PCMK__VALUE_ST_ASYNC_TIMEOUT_VALUE);
    pcmk__xe_set(notify_data, PCMK__XA_ST_CALLID, call_id);
    pcmk__xe_set_int(notify_data, PCMK__XA_ST_TIMEOUT, timeout);

    pcmk__trace("timeout update is %d for client %s and call id %s", timeout,
                client_id, call_id);

    if (client) {
        pcmk__ipc_send_xml(client, 0, notify_data, crm_ipc_server_event);
    }

    pcmk__xml_free(notify_data);
}

/*!
 * \internal
 * \brief Notify relevant IPC clients of a fencing operation result
 *
 * \param[in] type     Notification type
 * \param[in] result   Result of fencing operation (assume success if NULL)
 * \param[in] data     If not NULL, add to notification as call data
 */
void
fenced_send_notification(const char *type, const pcmk__action_result_t *result,
                         xmlNode *data)
{
    /* TODO: Standardize the contents of data */
    xmlNode *update_msg = pcmk__xe_create(NULL, PCMK__XE_NOTIFY);

    CRM_LOG_ASSERT(type != NULL);

    pcmk__xe_set(update_msg, PCMK__XA_T, PCMK__VALUE_ST_NOTIFY);
    pcmk__xe_set(update_msg, PCMK__XA_SUBT, type);
    pcmk__xe_set(update_msg, fenced.op, type);
    stonith__xe_set_result(update_msg, result);

    if (data != NULL) {
        xmlNode *wrapper = pcmk__xe_create(update_msg, PCMK__XE_ST_CALLDATA);

        pcmk__xml_copy(wrapper, data);
    }

    pcmk__trace("Notifying clients");
    pcmk__foreach_ipc_client(stonith_notify_client, update_msg);
    pcmk__xml_free(update_msg);
    pcmk__trace("Notify complete");
}

/*!
 * \internal
 * \brief Send notifications for a configuration change to subscribed clients
 *
 * \param[in] op      Notification type (\c STONITH_OP_DEVICE_ADD or
 *                    \c STONITH_OP_DEVICE_DEL)
 * \param[in] result  Operation result
 * \param[in] desc    Description of what changed (either device ID or string
 *                    representation of level
 *                    (<tt><target>[<level_index>]</tt>))
 */
void
fenced_send_config_notification(const char *op,
                                const pcmk__action_result_t *result,
                                const char *desc)
{
    xmlNode *notify_data = pcmk__xe_create(NULL, op);

    pcmk__xe_set(notify_data, PCMK__XA_ST_DEVICE_ID, desc);

    fenced_send_notification(op, result, notify_data);
    pcmk__xml_free(notify_data);
}

/*!
 * \internal
 * \brief Check whether a node does watchdog-fencing
 *
 * \param[in] node    Name of node to check
 *
 * \return TRUE if node found in stonith_watchdog_targets
 *         or stonith_watchdog_targets is empty indicating
 *         all nodes are doing watchdog-fencing
 */
gboolean
node_does_watchdog_fencing(const char *node)
{
    return ((stonith_watchdog_targets == NULL) ||
            pcmk__str_in_list(node, stonith_watchdog_targets, pcmk__str_casei));
}

/* @COMPAT Deprecated since 2.1.8. Use pcmk_list_fence_attrs() or
 * crm_resource --list-options=fencing instead of querying daemon metadata.
 *
 * NOTE: pcs (as of at least 0.11.8) uses this
 */
static int
fencer_metadata(void)
{
    const char *name = PCMK__SERVER_FENCED;
    const char *desc_short = N_("Instance attributes available for all "
                                "\"stonith\"-class resources");
    const char *desc_long = N_("Instance attributes available for all "
                               "\"stonith\"-class resources and used by "
                               "Pacemaker's fence daemon");

    return pcmk__daemon_metadata(out, name, desc_short, desc_long,
                                 pcmk__opt_fencing);
}

static GOptionEntry entries[] = {
    { "stand-alone", 's', G_OPTION_FLAG_NONE, G_OPTION_ARG_NONE,
      &fenced.stand_alone, N_("Intended for use in regression testing only"),
      NULL },

    { "cib-file", 0, G_OPTION_FLAG_NONE, G_OPTION_ARG_FILENAME, &cib_filename,
      N_("Process CIB from named file (with --stand-alone, intended for use "
         "in regression testing only)"),
      NULL },

    { "logfile", 'l', G_OPTION_FLAG_NONE, G_OPTION_ARG_FILENAME_ARRAY,
      &log_files, N_("Send logs to the additional named logfile"), NULL },

    { NULL }
};

static GOptionContext *
build_arg_context(pcmk__common_args_t *args, GOptionGroup **group)
{
    GOptionContext *context = NULL;

    context = pcmk__build_arg_context(args, "text (default), xml", group, NULL);
    pcmk__add_main_args(context, entries);
    return context;
}

static void
fenced_cleanup_cmdline(void)
{
    g_clear_pointer(&processed_args, g_strfreev);
    g_clear_pointer(&context, g_option_context_free);
    g_clear_pointer(&log_files, g_strfreev);
}

/*!
 * \internal
 * \brief  Quit the main loop and set the exit code to \c CRM_EX_OK
 *
 * \param[in] nsig  Ignored
 *
 * \note This is a main loop signal handler function.
 */
static void
fenced_shutdown(int nsig)
{
    pcmk__info("Terminating with %d clients", pcmk__ipc_client_count());
    pcmk__daemon_quit(&fenced, CRM_EX_OK);
}

static void
fenced_cleanup(void)
{
    fenced_cib_cleanup();
    fenced.ipc_fns->cleanup(&fenced);
    fenced_cluster_disconnect();
    fenced_scheduler_cleanup();

    free_stonith_remote_op_list();
    free_topology_list();
    fenced_free_device_table();
    free_metadata_cache();
}

int
main(int argc, char **argv)
{
    int rc = pcmk_rc_ok;

    GError *error = NULL;

    GOptionGroup *output_group = NULL;
    pcmk__common_args_t *args = NULL;

    atexit(fenced_cleanup_cmdline);

    args = pcmk__new_common_args(SUMMARY);
    processed_args = pcmk__cmdline_preproc(argv, "l");
    context = build_arg_context(args, &output_group);

    crm_log_preinit(NULL, argc, argv);

    pcmk__register_formats(output_group, NULL);
    if (!g_option_context_parse_strv(context, &processed_args, &error)) {
        fenced.ec = CRM_EX_USAGE;
        goto done;
    }

    rc = pcmk__output_new(&out, args->output_ty, args->output_dest, argv);
    if ((rc != pcmk_rc_ok) || (out == NULL)) {
        fenced.ec = CRM_EX_ERROR;
        g_set_error(&error, PCMK__EXITC_ERROR, fenced.ec,
                    "Error creating output format %s: %s",
                    args->output_ty, pcmk_rc_str(rc));
        goto done;
    }

    if (args->version) {
        out->version(out);
        goto done;
    }

    if ((g_strv_length(processed_args) >= 2)
        && pcmk__str_eq(processed_args[1], "metadata", pcmk__str_none)) {

        rc = fencer_metadata();
        if (rc != pcmk_rc_ok) {
            fenced.ec = CRM_EX_FATAL;
            g_set_error(&error, PCMK__EXITC_ERROR, fenced.ec,
                        "Unable to display metadata: %s", pcmk_rc_str(rc));
        }
        goto done;
    }

    // Open additional log files
    pcmk__add_logfiles(log_files, out);

    crm_log_init(NULL, LOG_INFO + args->verbosity, TRUE,
                 (args->verbosity > 0), argc, argv, FALSE);

    if (fenced.ipc_fns->already_running(&fenced)) {
        g_set_error(&error, PCMK__EXITC_ERROR, fenced.ec,
                    "Aborting start-up because a fencer instance is already active");
        pcmk__crit("%s", error->message);
        goto done;
    }

    pcmk__notice("Starting Pacemaker fencer");

    pcmk__cluster_init_node_caches();

    rc = fenced_scheduler_init();
    if (rc != pcmk_rc_ok) {
        fenced.ec = CRM_EX_FATAL;
        g_set_error(&error, PCMK__EXITC_ERROR, fenced.ec,
                    "Error initializing scheduler data: %s", pcmk_rc_str(rc));
        goto done;
    }

    if (fenced_cluster_connect() != pcmk_rc_ok) {
        fenced.ec = CRM_EX_FATAL;
        g_set_error(&error, PCMK__EXITC_ERROR, fenced.ec,
                    "Could not connect to the cluster");
        goto done;
    }

    fenced_set_local_node(fenced_cluster->priv->node_name);

    if (!fenced.stand_alone) {
        setup_cib();
    }

    fenced_init_device_table();
    init_topology_list();

    if (cib_filename != NULL) {
        // Load fencing-related configuration from a file (for testing)
        if (!fenced.stand_alone) {
            fenced.ec = CRM_EX_FATAL;
            g_set_error(&error, PCMK__EXITC_ERROR, fenced.ec,
                        "--cib-file is supported only with --stand-alone");
            goto done;
        }
        rc = fenced_load_cib_file(cib_filename);
        if (rc != pcmk_rc_ok) {
            fenced.ec = CRM_EX_FATAL;
            g_set_error(&error, PCMK__EXITC_ERROR, fenced.ec,
                        "Could not process CIB file %s: %s",
                        cib_filename, pcmk_rc_str(rc));
            goto done;
        }
    }

    if (!fenced_ipc_init()) {
        fenced.ec = CRM_EX_FATAL;
        goto done;
    }

    rc = pcmk__daemon_init(&fenced, fenced_handlers);
    if (rc != pcmk_rc_ok) {
        fenced.ec = (rc == EIO) ? CRM_EX_FATAL : CRM_EX_ERROR;
        g_set_error(&error, PCMK__EXITC_ERROR, fenced.ec,
                    "Error initializing daemon object: %s",
                    pcmk_rc_str(rc));
        goto done;
    }

    mainloop_add_signal(SIGTERM, fenced_shutdown);

    pcmk__daemon_run(&fenced);

done:
    /* If we got here through any of the "goto done" calls instead of by the
     * main loop quitting on SIGTERM, shutting_down will still be false.  Set
     * it here so fenced_cleanup -> fenced_cib_cleanup -> cib_connection_destroy
     * doesn't call pcmk__daemon_quit with no main loop.
     */
    fenced.shutting_down = true;

    fenced_cleanup();

    pcmk__output_and_clear_error(&error, out);

    if (out != NULL) {
        out->finish(out, fenced.ec, true, NULL);
        pcmk__output_free(out);
    }

    pcmk__unregister_formats();
    crm_exit(fenced.ec);
}
