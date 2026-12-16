/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#define _GNU_SOURCE
#include <setjmp.h>
#include <stdio.h>
#include <cmocka.h>
#include <stdlib.h>
#include <string.h>

#include "shared.h"
#include "active_responses.h"
#include "firewall_helpers.h"

#include "../wrappers/common.h"
#include "../wrappers/posix/unistd_wrappers.h"
#include "../wrappers/wazuh/shared/binaries_op_wrappers.h"
#include "../wrappers/wazuh/shared/exec_op_wrappers.h"

/* block-ip-unix.c is compiled into this target with its main renamed (see CMakeLists.txt) */
firewall_result_t try_iptables(const char *srcip, int action, int ip_version, const char *argv0);

int __wrap_acquire_ar_lock(__attribute__((unused)) lock_context_t *ctx) {
    return mock_type(int);
}

void __wrap_release_ar_lock(__attribute__((unused)) lock_context_t *ctx) {
}

/* Every iptables run, in order, as one line: try_iptables() drains each command's output before it waits
 * for it, and the stream below records the command line wpopenv() captured when that drain starts */
#define MAX_RUNS 16
static char runs[MAX_RUNS][512];
static int run_count;
static wfd_t *wfds[MAX_RUNS];
static int wfd_count;

/* What one run writes, and whether its command line is recorded */
typedef struct {
    bool recorded;
    const char *output;
    size_t pos;
} run_slot;

static run_slot slots[MAX_RUNS];

static ssize_t record_run(void *cookie, char *buf, size_t size) {
    run_slot *slot = cookie;

    if (!slot->recorded && run_count < MAX_RUNS) {
        char *line = runs[run_count++];
        line[0] = '\0';
        for (int i = 0; i < wpopenv_captured_argc(); i++) {
            strncat(line, i ? " " : "", 511 - strlen(line));
            strncat(line, wpopenv_captured_argv(i), 511 - strlen(line));
        }
        slot->recorded = true;
    }

    if (!slot->output) {
        return 0;
    }

    size_t left = strlen(slot->output) - slot->pos;
    size_t n = left < size ? left : size;
    memcpy(buf, slot->output + slot->pos, n);
    slot->pos += n;
    return n;
}

/* One iptables run that writes output and exits with code */
static void expect_run_output(int code, const char *output) {
    assert_true(wfd_count < MAX_RUNS);
    cookie_io_functions_t io = {.read = record_run};
    wfd_t *wfd = calloc(1, sizeof(wfd_t));
    slots[wfd_count] = (run_slot){.recorded = false, .output = output, .pos = 0};
    wfd->file_out = fopencookie(&slots[wfd_count], "r", io);
    wfds[wfd_count++] = wfd;

    will_return(__wrap_wpopenv, wfd);
    will_return(__wrap_wpclose, code << 8);
}

/* One iptables run that exits with code */
static void expect_run(int code) {
    expect_run_output(code, NULL);
}

/* The iptables-restore runs: what try_iptables() writes to each is kept in restore_input */
#define MAX_RESTORES 2
static char *restore_input[MAX_RESTORES];
static size_t restore_size[MAX_RESTORES];
static int restore_count;

static void expect_restore_binary(const char *name, int found) {
    char path[64];
    snprintf(path, sizeof(path), "/usr/sbin/%s", name);
    expect_string(__wrap_get_binary_path, command, name);
    will_return(__wrap_get_binary_path, strdup(path));
    will_return(__wrap_get_binary_path, found ? 0 : -1);
}

static void expect_restore_run(int code) {
    assert_true(restore_count < MAX_RESTORES);
    expect_run(code);
    wfds[wfd_count - 1]->file_in = open_memstream(&restore_input[restore_count], &restore_size[restore_count]);
    restore_count++;
}

static void expect_restore(int code) {
    expect_restore_binary("iptables-restore", 1);
    expect_restore_run(code);
}

static void expect_iptables(const char *name) {
    char path[64];
    snprintf(path, sizeof(path), "/usr/sbin/%s", name);
    expect_string(__wrap_get_binary_path, command, name);
    will_return(__wrap_get_binary_path, strdup(path));
    will_return(__wrap_get_binary_path, 0);
    will_return(__wrap_acquire_ar_lock, 0);
}

static int setup(__attribute__((unused)) void **state) {
    run_count = 0;
    wfd_count = 0;
    for (int i = 0; i < MAX_RESTORES; i++) {
        restore_input[i] = NULL;
        restore_size[i] = 0;
    }
    restore_count = 0;
    return 0;
}

static int teardown(__attribute__((unused)) void **state) {
    for (int i = 0; i < wfd_count; i++) {
        // try_iptables() closes the stream it writes to iptables-restore
        fclose(wfds[i]->file_out);
        free(wfds[i]);
    }
    for (int i = 0; i < MAX_RESTORES; i++) {
        free(restore_input[i]);
    }
    return 0;
}

#define RULE(op) "/usr/sbin/iptables " op " wazuh-active-response -s 10.0.0.1 -j DROP"
#define NEW_CHAIN "/usr/sbin/iptables -N wazuh-active-response"
#define JUMP(op, chain) "/usr/sbin/iptables " op " " chain " -j wazuh-active-response"
#define LIST(chain) "/usr/sbin/iptables -S " chain
#define RESTORE "/usr/sbin/iptables-restore --noflush"
#define CHAIN_EXISTS "iptables: Chain already exists.\n"

// What `iptables -S <chain>` writes: the jump first, no jump, or the jump below a rule added later
#define JUMP_FIRST(chain) "-P " chain " ACCEPT\n-A " chain " -j wazuh-active-response\n-A " chain " -s 10.9.9.9/32 -j DROP\n"
#define NO_JUMP(chain) "-P " chain " ACCEPT\n"
#define JUMP_BELOW(chain) "-P " chain " ACCEPT\n-A " chain " -p tcp -m tcp --dport 22 -j ACCEPT\n" \
                          "-A " chain " -j wazuh-active-response\n"

static void test_enable_inserts_rule_in_own_chain(void **state) {
    expect_iptables("iptables");
    // Not there yet (an identical rule of the administrator in INPUT does not count): the chain is created
    expect_run(0);
    expect_run(1);
    expect_run_output(0, NO_JUMP("INPUT"));
    expect_run(0);
    expect_run_output(0, NO_JUMP("FORWARD"));
    expect_run(0);
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    // The jumps before the rule
    assert_int_equal(run_count, 7);
    assert_string_equal(runs[0], NEW_CHAIN);
    assert_string_equal(runs[1], RULE("-C"));
    assert_string_equal(runs[2], LIST("INPUT"));
    assert_string_equal(runs[3], JUMP("-I", "INPUT"));
    assert_string_equal(runs[4], LIST("FORWARD"));
    assert_string_equal(runs[5], JUMP("-I", "FORWARD"));
    assert_string_equal(runs[6], RULE("-I"));
}

static void test_enable_existing_chain_not_an_error(void **state) {
    expect_iptables("iptables");
    // The chain is there from another block: -N fails, the insert goes on
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(1);
    expect_run_output(0, JUMP_FIRST("INPUT"));
    expect_run_output(0, JUMP_FIRST("FORWARD"));
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 5);
    assert_string_equal(runs[2], LIST("INPUT"));
    assert_string_equal(runs[3], LIST("FORWARD"));
    assert_string_equal(runs[4], RULE("-I"));
}

static void test_enable_rule_present_not_added_again(void **state) {
    expect_iptables("iptables");
    // Applied again after a restart, or restored with a saved rule set: block-ip's rule and jumps are there
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run_output(0, JUMP_FIRST("INPUT"));
    expect_run_output(0, JUMP_FIRST("FORWARD"));

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 4);
    assert_string_equal(runs[1], RULE("-C"));
    assert_string_equal(runs[2], LIST("INPUT"));
    assert_string_equal(runs[3], LIST("FORWARD"));
}

static void test_enable_jump_listed_with_trailing_space(void **state) {
    expect_iptables("iptables");
    // iptables 1.4.7 (RHEL 6) ends each listed rule with a space: the jump is still recognized, not added again
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run_output(0, "-P INPUT ACCEPT \n-A INPUT -j wazuh-active-response \n-A INPUT -s 10.9.9.9/32 -j DROP \n");
    expect_run_output(0, "-P FORWARD ACCEPT \n-A FORWARD -j wazuh-active-response \n");

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 4);
    assert_string_equal(runs[3], LIST("FORWARD"));
}

static void test_enable_moves_jump_back_to_top(void **state) {
    expect_iptables("iptables");
    // An ACCEPT put above the jump after it was created, and a second copy of the jump: one transaction deletes
    // both by their rule and inserts one at the top
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run_output(0, JUMP_BELOW("INPUT") "-A INPUT -j wazuh-active-response\n");
    expect_restore(0);
    expect_run_output(0, JUMP_FIRST("FORWARD"));

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 5);
    assert_string_equal(runs[3], RESTORE);
    assert_string_equal(runs[4], LIST("FORWARD"));
    assert_string_equal(restore_input[0], "*filter\n"
                                       "-D INPUT -j wazuh-active-response\n"
                                       "-D INPUT -j wazuh-active-response\n"
                                       "-I INPUT -j wazuh-active-response\n"
                                       "COMMIT\n");
}

static void test_enable_extra_jump_copies_removed(void **state) {
    expect_iptables("iptables");
    // The jump is first, with a second copy below left by a move that could not run: one transaction leaves one
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run_output(0, JUMP_FIRST("INPUT") "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n"
                         "-A INPUT -j wazuh-active-response\n");
    expect_restore(0);
    expect_run_output(0, JUMP_FIRST("FORWARD"));

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 5);
    assert_string_equal(runs[3], RESTORE);
    assert_string_equal(restore_input[0], "*filter\n"
                                          "-D INPUT -j wazuh-active-response\n"
                                          "-D INPUT -j wazuh-active-response\n"
                                          "-I INPUT -j wazuh-active-response\n"
                                          "COMMIT\n");
}

static void test_enable_extra_jump_copies_kept_without_restore(void **state) {
    expect_iptables("iptables");
    // Without iptables-restore the extra copy stays below: the jump is first already, nothing else is added
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run_output(0, JUMP_FIRST("INPUT") "-A INPUT -j wazuh-active-response\n");
    expect_restore_binary("iptables-restore", 0);
    expect_run_output(0, JUMP_FIRST("FORWARD"));

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 4);
    assert_string_equal(runs[3], LIST("FORWARD"));
}

static void test_enable_jump_move_fails_second_jump_on_top(void **state) {
    expect_iptables("iptables");
    // The move fails (the chain changed meanwhile, the transaction changed nothing): another jump goes on top, and
    // the one below never matches anything the first did not
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run_output(0, JUMP_BELOW("INPUT"));
    expect_restore(1);
    expect_run(0);
    expect_run_output(0, JUMP_FIRST("FORWARD"));

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 6);
    assert_string_equal(runs[3], RESTORE);
    assert_string_equal(runs[4], JUMP("-I", "INPUT"));
    assert_string_equal(runs[5], LIST("FORWARD"));
}

static void test_enable_rule_present_jump_stuck_below_block_kept(void **state) {
    expect_iptables("iptables");
    // Applied again, and neither the move nor another jump on top work: the block stays as it was, neither removed
    // nor doubled by the next method of the chain
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run_output(0, JUMP_BELOW("INPUT"));
    expect_restore(1);
    expect_run(1);
    expect_run_output(0, JUMP_FIRST("FORWARD"));

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 6);
    assert_string_equal(runs[5], LIST("FORWARD"));
}

static void test_enable_new_rule_jump_stuck_below_inserts_nothing(void **state) {
    expect_iptables("iptables");
    // A new rule below an ACCEPT could let the address through: not inserted, the next method of the chain blocks
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(1);
    expect_run_output(0, JUMP_BELOW("INPUT"));
    expect_restore(1);
    expect_run(1);
    expect_run_output(0, JUMP_FIRST("FORWARD"));

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 6);
    assert_string_equal(runs[5], LIST("FORWARD"));
}

static void test_enable_rule_present_jump_missing_rule_removed(void **state) {
    expect_iptables("iptables");
    // Applied again after INPUT was flushed, and the jump cannot be put back: the rule would not apply there, so it
    // is removed and the method fails, for the next method of the chain to block alone
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run_output(0, NO_JUMP("INPUT"));
    expect_run(1);
    expect_run_output(0, JUMP_FIRST("FORWARD"));
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 6);
    assert_string_equal(runs[3], JUMP("-I", "INPUT"));
    assert_string_equal(runs[5], RULE("-D"));
}

static void test_enable_rule_present_list_fails_block_kept(void **state) {
    expect_iptables("iptables");
    // INPUT cannot be listed: nothing says the block does not apply, so it stays
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run(1);
    expect_run_output(0, JUMP_FIRST("FORWARD"));

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 4);
    assert_string_equal(runs[2], LIST("INPUT"));
    assert_string_equal(runs[3], LIST("FORWARD"));
}

static void test_enable_new_rule_list_fails_inserts_nothing(void **state) {
    expect_iptables("iptables");
    // A new rule is not inserted while a chain could not be listed
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(1);
    expect_run(1);
    expect_run_output(0, JUMP_FIRST("FORWARD"));

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 4);
    assert_string_equal(runs[3], LIST("FORWARD"));
}

static void test_enable_new_rule_without_restore_second_jump_on_top(void **state) {
    expect_iptables("iptables");
    // iptables-restore missing: another jump goes on top, so the new rule applies before the other rule
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(1);
    expect_run_output(0, JUMP_BELOW("INPUT"));
    expect_restore_binary("iptables-restore", 0);
    expect_run(0);
    expect_run_output(0, JUMP_FIRST("FORWARD"));
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 6);
    assert_string_equal(runs[3], JUMP("-I", "INPUT"));
    assert_string_equal(runs[4], LIST("FORWARD"));
    assert_string_equal(runs[5], RULE("-I"));
}

static void test_restore_retried_while_xtables_lock_busy(void **state) {
    expect_iptables("ip6tables");
    // ip6tables-restore for IPv6, tried again with the whole transaction while the xtables lock is busy
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run_output(0, JUMP_BELOW("INPUT"));
    expect_restore_binary("ip6tables-restore", 1);
    expect_restore_run(4);
    expect_value(__wrap_sleep, seconds, 1);
    expect_restore_run(0);
    expect_run_output(0, JUMP_FIRST("FORWARD"));

    assert_int_equal(try_iptables("2001:db8::1", ENABLE_COMMAND, 6, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(restore_count, 2);
    assert_string_equal(runs[3], "/usr/sbin/ip6tables-restore --noflush");
    assert_string_equal(restore_input[0], restore_input[1]);
    assert_string_equal(restore_input[1], "*filter\n"
                                          "-D INPUT -j wazuh-active-response\n"
                                          "-I INPUT -j wazuh-active-response\n"
                                          "COMMIT\n");
}

static void test_restore_gone_does_not_kill_block_ip(void **state) {
    expect_iptables("iptables");
    // iptables-restore exited before reading: the write fails instead of a SIGPIPE killing block-ip with its lock
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run_output(0, JUMP_BELOW("INPUT"));
    expect_restore_binary("iptables-restore", 1);
    expect_run(1);
    int fds[2];
    assert_int_equal(pipe(fds), 0);
    close(fds[0]);
    wfds[wfd_count - 1]->file_in = fdopen(fds[1], "w");
    expect_run(0);
    expect_run_output(0, JUMP_FIRST("FORWARD"));

    // The failed move is handled as any other: another jump on top
    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 6);
    assert_string_equal(runs[3], RESTORE);
    assert_string_equal(runs[4], JUMP("-I", "INPUT"));
}

static void test_enable_restores_missing_jump(void **state) {
    expect_iptables("iptables");
    // The rule is there but FORWARD was flushed
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run_output(0, JUMP_FIRST("INPUT"));
    expect_run_output(0, NO_JUMP("FORWARD"));
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 5);
    assert_string_equal(runs[4], JUMP("-I", "FORWARD"));
}

static void test_enable_check_not_run_inserts_nothing(void **state) {
    expect_iptables("iptables");
    // The check could not be run (execvp failed): it says nothing about the rule, so no insert that could duplicate it
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(127);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 2);
    assert_string_equal(runs[1], RULE("-C"));
}

static void test_enable_check_lock_busy_inserts_nothing(void **state) {
    expect_iptables("iptables");
    // The check keeps meeting the xtables lock
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 1);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 2);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 3);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 4);
    expect_run(4);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 6);
    assert_string_equal(runs[5], RULE("-C"));
}

static void test_enable_jump_failure_inserts_nothing(void **state) {
    expect_iptables("iptables");
    // A rule that cannot be reached is not inserted: the next method of the chain blocks instead, alone
    expect_run(0);
    expect_run(1);
    expect_run_output(0, NO_JUMP("INPUT"));
    expect_run(1);
    expect_run_output(0, NO_JUMP("FORWARD"));
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 6);
    assert_string_equal(runs[3], JUMP("-I", "INPUT"));
    assert_string_equal(runs[5], JUMP("-I", "FORWARD"));
}

static void test_enable_insert_fails(void **state) {
    expect_iptables("iptables");
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(1);
    expect_run_output(0, JUMP_FIRST("INPUT"));
    expect_run_output(0, JUMP_FIRST("FORWARD"));
    expect_run(1);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 5);
    assert_string_equal(runs[4], RULE("-I"));
}

static void test_disable_removes_rule_from_own_chain(void **state) {
    expect_iptables("iptables");
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", DISABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    // Only block-ip's chain is touched, so an identical rule of the administrator stays; the jumps stay too
    assert_int_equal(run_count, 1);
    assert_string_equal(runs[0], RULE("-D"));
}

static void test_disable_rule_absent_fails(void **state) {
    expect_iptables("iptables");
    // Already gone: the delete fails as before, so the next method of the chain is tried
    expect_run(1);

    assert_int_equal(try_iptables("10.0.0.1", DISABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 1);
    assert_string_equal(runs[0], RULE("-D"));
}

static void test_ipv6_uses_ip6tables(void **state) {
    expect_iptables("ip6tables");
    expect_run(0);

    assert_int_equal(try_iptables("2001:db8::1", DISABLE_COMMAND, 6, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 1);
    assert_string_equal(runs[0], "/usr/sbin/ip6tables -D wazuh-active-response -s 2001:db8::1 -j DROP");
}

static void test_check_retried_while_xtables_lock_busy(void **state) {
    expect_iptables("iptables");
    // The check meets the xtables lock taken (4), then finds the rule
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 1);
    expect_run(0);
    expect_run_output(0, JUMP_FIRST("INPUT"));
    expect_run_output(0, JUMP_FIRST("FORWARD"));

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    // Not taken for an absent rule: nothing is inserted
    assert_int_equal(run_count, 5);
    assert_string_equal(runs[1], RULE("-C"));
    assert_string_equal(runs[2], RULE("-C"));
    assert_string_equal(runs[3], LIST("INPUT"));
    assert_string_equal(runs[4], LIST("FORWARD"));
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_enable_inserts_rule_in_own_chain, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_existing_chain_not_an_error, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_rule_present_not_added_again, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_jump_listed_with_trailing_space, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_moves_jump_back_to_top, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_extra_jump_copies_removed, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_extra_jump_copies_kept_without_restore, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_jump_move_fails_second_jump_on_top, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_rule_present_jump_stuck_below_block_kept, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_new_rule_jump_stuck_below_inserts_nothing, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_rule_present_jump_missing_rule_removed, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_rule_present_list_fails_block_kept, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_new_rule_list_fails_inserts_nothing, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_new_rule_without_restore_second_jump_on_top, setup, teardown),
        cmocka_unit_test_setup_teardown(test_restore_retried_while_xtables_lock_busy, setup, teardown),
        cmocka_unit_test_setup_teardown(test_restore_gone_does_not_kill_block_ip, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_restores_missing_jump, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_check_not_run_inserts_nothing, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_check_lock_busy_inserts_nothing, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_jump_failure_inserts_nothing, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_insert_fails, setup, teardown),
        cmocka_unit_test_setup_teardown(test_disable_removes_rule_from_own_chain, setup, teardown),
        cmocka_unit_test_setup_teardown(test_disable_rule_absent_fails, setup, teardown),
        cmocka_unit_test_setup_teardown(test_ipv6_uses_ip6tables, setup, teardown),
        cmocka_unit_test_setup_teardown(test_check_retried_while_xtables_lock_busy, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
