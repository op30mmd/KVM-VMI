// SPDX-License-Identifier: GPL-2.0
/*
 * kvmi-client - a complete KVMI introspection client.
 *
 * The tool listens on a socket (QEMU's introspection chardev connects to
 * it), performs the QEMU handshake and then provides an interactive shell
 * that can issue every KVMI command of the current ABI.  vCPU events are
 * printed and answered with CONTINUE (the CR/MSR reply carries the value
 * back unchanged); the VM UNHOOK event closes the connection.
 *
 * Usage: kvmi-client [tcp:HOST:PORT | unix:PATH]
 *        (default: tcp:127.0.0.1:4444)
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "linux-kvmi.h"

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define MAX_MSG_SIZE 8192
#define MAX_HANDSHAKE_SIZE 4096
#define UNMAPPED_GVA (~0ULL)

#define CHECK_REPLY_SIZE(sz, need) \
    do { \
        if ((sz) < (need)) { \
            printf("short KVMI reply (%zu bytes)\n", (size_t)(sz)); \
            return; \
        } \
    } while (0)

static int kvmi_fd = -1;
static bool connected;
static bool show_arch;
static uint32_t next_seq = 1;

static int read_full(void *buf, size_t len)
{
    uint8_t *p = buf;

    while (len) {
        ssize_t n = read(kvmi_fd, p, len);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        p += n;
        len -= n;
    }
    return 0;
}

static int write_full(const void *buf, size_t len)
{
    const uint8_t *p = buf;

    while (len) {
        ssize_t n = send(kvmi_fd, p, len, MSG_NOSIGNAL);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        p += n;
        len -= n;
    }
    return 0;
}

static int read_message(struct kvmi_msg_hdr *hdr, uint8_t *buf, size_t buf_size)
{
    if (read_full(hdr, sizeof(*hdr)))
        return -1;

    if (hdr->size > buf_size) {
        uint8_t tmp[256];
        size_t left = hdr->size;

        while (left) {
            size_t n = left > sizeof(tmp) ? sizeof(tmp) : left;

            if (read_full(tmp, n))
                return -1;
            left -= n;
        }
        fprintf(stderr, "message %u too large (%u)\n", hdr->id, hdr->size);
        return -1;
    }

    if (hdr->size && read_full(buf, hdr->size))
        return -1;

    return 0;
}

static int handshake(void)
{
    struct {
        uint32_t struct_size;
        uint8_t cookie_hash[20];
    } reply = { .struct_size = sizeof(reply) };
    uint32_t struct_size;
    uint8_t buf[MAX_HANDSHAKE_SIZE];

    if (read_full(&struct_size, sizeof(struct_size)))
        return -1;

    if (struct_size < sizeof(struct_size) || struct_size > sizeof(buf)) {
        fprintf(stderr, "invalid handshake size %u\n", struct_size);
        return -1;
    }
    if (read_full(buf, struct_size - sizeof(struct_size)))
        return -1;

    printf("handshake: struct_size=%u\n", struct_size);
    /* no key configured: the cookie hash is all zeroes */
    return write_full(&reply, sizeof(reply));
}

static const char *access_str(unsigned int access)
{
    static char str[4];

    str[0] = access & KVMI_PAGE_ACCESS_R ? 'r' : '-';
    str[1] = access & KVMI_PAGE_ACCESS_W ? 'w' : '-';
    str[2] = access & KVMI_PAGE_ACCESS_X ? 'x' : '-';
    str[3] = 0;
    return str;
}

static void send_event_reply(uint16_t vcpu, uint16_t event, uint32_t seq,
                             const void *extra, size_t extra_size)
{
    struct kvmi_msg_hdr hdr = {
        .id = KVMI_VCPU_EVENT,
        .size = sizeof(struct kvmi_vcpu_hdr) +
                sizeof(struct kvmi_vcpu_event_reply) + extra_size,
        .seq = seq,
    };
    struct kvmi_vcpu_hdr vhdr = { .vcpu = vcpu };
    struct kvmi_vcpu_event_reply rpl = {
        .action = KVMI_EVENT_ACTION_CONTINUE,
        .event = event,
    };

    if (write_full(&hdr, sizeof(hdr)) ||
        write_full(&vhdr, sizeof(vhdr)) ||
        write_full(&rpl, sizeof(rpl)) ||
        (extra_size && write_full(extra, extra_size)))
        fprintf(stderr, "failed to reply to event %u\n", event);
}

static void print_event(const struct kvmi_msg_hdr *hdr, const uint8_t *buf)
{
    const struct kvmi_event_hdr *ev_hdr = (const void *)buf;
    const struct kvmi_vcpu_event *ev;
    size_t off = sizeof(*ev_hdr);
    const uint8_t *specific;
    size_t specific_size;

    if (hdr->size < sizeof(*ev_hdr)) {
        fprintf(stderr, "truncated event header; closing connection\n");
        connected = false;
        shutdown(kvmi_fd, SHUT_RDWR);
        return;
    }
    printf("[event %u seq %u]", ev_hdr->event, hdr->seq);

    if (!(ev_hdr->event & 1)) {
        printf(" (vm event)\n");
        if (ev_hdr->event == KVMI_VM_EVENT_UNHOOK) {
            printf("UNHOOK received, closing the connection\n");
            connected = false;
            shutdown(kvmi_fd, SHUT_RDWR);
        }
        return;
    }

    if (hdr->size < off + sizeof(*ev)) {
        printf(" (truncated; closing connection)\n");
        connected = false;
        shutdown(kvmi_fd, SHUT_RDWR);
        return;
    }

    ev = (const void *)(buf + off);
    if (ev->size < sizeof(*ev) || off + ev->size > hdr->size) {
        printf(" (invalid size; closing connection)\n");
        connected = false;
        shutdown(kvmi_fd, SHUT_RDWR);
        return;
    }
    off += ev->size;
    specific = buf + off;
    specific_size = hdr->size - off;

    printf(" vcpu=%u mode=%u rip=0x%" PRIx64 " rsp=0x%" PRIx64
           " cr3=0x%" PRIx64 "\n",
           ev->vcpu, ev->arch.mode, (uint64_t)ev->arch.regs.rip,
           (uint64_t)ev->arch.regs.rsp, (uint64_t)ev->arch.sregs.cr3);

    if (show_arch) {
        printf("  regs: rax=0x%" PRIx64 " rbx=0x%" PRIx64 " rcx=0x%" PRIx64
               " rdx=0x%" PRIx64 " rsi=0x%" PRIx64 " rdi=0x%" PRIx64 "\n",
               (uint64_t)ev->arch.regs.rax, (uint64_t)ev->arch.regs.rbx,
               (uint64_t)ev->arch.regs.rcx, (uint64_t)ev->arch.regs.rdx,
               (uint64_t)ev->arch.regs.rsi, (uint64_t)ev->arch.regs.rdi);
        printf("  sregs: cr0=0x%" PRIx64 " cr3=0x%" PRIx64 " cr4=0x%" PRIx64
               " efer=0x%" PRIx64 "\n",
               (uint64_t)ev->arch.sregs.cr0, (uint64_t)ev->arch.sregs.cr3,
               (uint64_t)ev->arch.sregs.cr4, (uint64_t)ev->arch.sregs.efer);
        printf("  msrs: star=0x%" PRIx64 " lstar=0x%" PRIx64 " pat=0x%" PRIx64
               "\n",
               (uint64_t)ev->arch.msrs.star, (uint64_t)ev->arch.msrs.lstar,
               (uint64_t)ev->arch.msrs.pat);
    }

    switch (ev_hdr->event) {
    case KVMI_VCPU_EVENT_CR: {
        const struct kvmi_vcpu_event_cr *e = (const void *)specific;
        struct kvmi_vcpu_event_cr_reply rpl;

        if (specific_size < sizeof(*e)) {
            fprintf(stderr, "truncated CR event; closing connection\n");
            connected = false;
            shutdown(kvmi_fd, SHUT_RDWR);
            return;
        }
        rpl = (struct kvmi_vcpu_event_cr_reply){ .new_val = e->new_value };
        if (specific_size >= sizeof(*e))
            printf("  CR%u 0x%" PRIx64 " -> 0x%" PRIx64 "\n",
                   e->cr, (uint64_t)e->old_value, (uint64_t)e->new_value);
        send_event_reply(ev->vcpu, ev_hdr->event, hdr->seq, &rpl, sizeof(rpl));
        break;
    }
    case KVMI_VCPU_EVENT_MSR: {
        const struct kvmi_vcpu_event_msr *e = (const void *)specific;
        struct kvmi_vcpu_event_msr_reply rpl;

        if (specific_size < sizeof(*e)) {
            fprintf(stderr, "truncated MSR event; closing connection\n");
            connected = false;
            shutdown(kvmi_fd, SHUT_RDWR);
            return;
        }
        rpl = (struct kvmi_vcpu_event_msr_reply){ .new_val = e->new_value };
        if (specific_size >= sizeof(*e))
            printf("  MSR 0x%x 0x%" PRIx64 " -> 0x%" PRIx64 "\n",
                   e->msr, (uint64_t)e->old_value, (uint64_t)e->new_value);
        send_event_reply(ev->vcpu, ev_hdr->event, hdr->seq, &rpl, sizeof(rpl));
        break;
    }
    case KVMI_VCPU_EVENT_BREAKPOINT: {
        const struct kvmi_vcpu_event_breakpoint *e = (const void *)specific;

        if (specific_size >= sizeof(*e))
            printf("  breakpoint gpa=0x%" PRIx64 " insn_len=%u\n",
                   (uint64_t)e->gpa, e->insn_len);
        send_event_reply(ev->vcpu, ev_hdr->event, hdr->seq, NULL, 0);
        break;
    }
    case KVMI_VCPU_EVENT_PF: {
        const struct kvmi_vcpu_event_pf *e = (const void *)specific;

        if (specific_size >= sizeof(*e))
            printf("  PF gva=0x%" PRIx64 " gpa=0x%" PRIx64 " access=%s\n",
                   (uint64_t)e->gva, (uint64_t)e->gpa, access_str(e->access));
        send_event_reply(ev->vcpu, ev_hdr->event, hdr->seq, NULL, 0);
        break;
    }
    case KVMI_VCPU_EVENT_TRAP: {
        const struct kvmi_vcpu_event_trap *e = (const void *)specific;

        if (specific_size >= sizeof(*e))
            printf("  trap nr=%u error=0x%x address=0x%" PRIx64 "\n",
                   e->nr, e->error_code, (uint64_t)e->address);
        send_event_reply(ev->vcpu, ev_hdr->event, hdr->seq, NULL, 0);
        break;
    }
    case KVMI_VCPU_EVENT_XSETBV: {
        const struct kvmi_vcpu_event_xsetbv *e = (const void *)specific;

        if (specific_size >= sizeof(*e))
            printf("  XSETBV xcr%u 0x%" PRIx64 " -> 0x%" PRIx64 "\n",
                   e->xcr, (uint64_t)e->old_value, (uint64_t)e->new_value);
        send_event_reply(ev->vcpu, ev_hdr->event, hdr->seq, NULL, 0);
        break;
    }
    case KVMI_VCPU_EVENT_DESCRIPTOR: {
        const struct kvmi_vcpu_event_descriptor *e = (const void *)specific;

        if (specific_size >= sizeof(*e))
            printf("  descriptor=%u write=%u\n", e->descriptor, e->write);
        send_event_reply(ev->vcpu, ev_hdr->event, hdr->seq, NULL, 0);
        break;
    }
    case KVMI_VCPU_EVENT_SINGLESTEP: {
        const struct kvmi_vcpu_event_singlestep *e = (const void *)specific;

        if (specific_size >= sizeof(*e))
            printf("  singlestep failed=%u\n", e->failed);
        send_event_reply(ev->vcpu, ev_hdr->event, hdr->seq, NULL, 0);
        break;
    }
    case KVMI_VCPU_EVENT_PAUSE:
    case KVMI_VCPU_EVENT_HYPERCALL:
    default:
        send_event_reply(ev->vcpu, ev_hdr->event, hdr->seq, NULL, 0);
        break;
    }
}

/*
 * Send a command and wait for its reply, handling events that arrive in
 * between.  The reply payload (after the error code) is copied to @rpl when
 * it is not NULL; @rpl_size is in/out.
 */
static int request(uint16_t id, const void *req, size_t req_size,
                   void *rpl, size_t *rpl_size)
{
    struct kvmi_msg_hdr hdr = { .id = id, .size = req_size, .seq = next_seq++ };
    uint32_t seq = hdr.seq;

    if (!next_seq)
        next_seq = 1;

    if (req_size > UINT16_MAX) {
        fprintf(stderr, "request too large\n");
        return -1;
    }

    if (rpl && rpl_size)
        memset(rpl, 0, *rpl_size);

    if (write_full(&hdr, sizeof(hdr)) || (req_size && write_full(req, req_size)))
        return -1;

    for (;;) {
        struct kvmi_msg_hdr rh;
        uint8_t buf[MAX_MSG_SIZE];
        struct kvmi_error_code ec;

        if (read_message(&rh, buf, sizeof(buf)))
            return -1;

        if (rh.id == KVMI_VM_EVENT || rh.id == KVMI_VCPU_EVENT) {
            print_event(&rh, buf);
            continue;
        }

        if (rh.seq != seq) {
            fprintf(stderr, "unexpected reply seq %u (want %u)\n", rh.seq, seq);
            continue;
        }

        if (rh.size < sizeof(ec))
            return -1;
        memcpy(&ec, buf, sizeof(ec));
        if (rpl && rpl_size) {
            size_t n = rh.size - sizeof(ec);

            if (n > *rpl_size)
                n = *rpl_size;
            memcpy(rpl, buf + sizeof(ec), n);
            /* report what was copied, not the untruncated wire size */
            *rpl_size = n;
        }
        if (ec.err) {
            fprintf(stderr, "KVMI error %d\n", ec.err);
            return -1;
        }
        return 0;
    }
}

static uint64_t arg_u64(const char *s)
{
    return strtoull(s, NULL, 0);
}

static bool arg_bool(const char *s)
{
    return !strcmp(s, "1") || !strcasecmp(s, "on") || !strcasecmp(s, "true");
}

static void cmd_version(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    struct kvmi_get_version_reply r;
    size_t size = sizeof(r);

    if (request(KVMI_GET_VERSION, NULL, 0, &r, &size))
        return;
    CHECK_REPLY_SIZE(size, sizeof(r));
    printf("version=%u max_msg_size=%u singlestep=%u views=%u spp=%u"
           " ve=%u vmfunc=%u eptp=%u\n",
           r.version, r.max_msg_size, r.features.singlestep,
           r.features.views, r.features.spp, r.features.ve,
           r.features.vmfunc, r.features.eptp);
}

static void cmd_info(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    struct kvmi_vm_get_info_reply r;
    size_t size = sizeof(r);

    if (request(KVMI_VM_GET_INFO, NULL, 0, &r, &size))
        return;
    CHECK_REPLY_SIZE(size, sizeof(r));
    printf("vcpu_count=%u\n", r.vcpu_count);
}

static void cmd_check_command(int argc, char **argv)
{
    struct kvmi_vm_check_command r = { .id = argc > 0 ? arg_u64(argv[0]) : 0 };

    if (!request(KVMI_VM_CHECK_COMMAND, &r, sizeof(r), NULL, NULL))
        printf("command %u allowed\n", r.id);
}

static void cmd_check_event(int argc, char **argv)
{
    struct kvmi_vm_check_event r = { .id = argc > 0 ? arg_u64(argv[0]) : 0 };

    if (!request(KVMI_VM_CHECK_EVENT, &r, sizeof(r), NULL, NULL))
        printf("event %u allowed\n", r.id);
}

static void cmd_control_event(int argc, char **argv)
{
    struct kvmi_vm_control_events r = {
        .event_id = argc > 0 ? arg_u64(argv[0]) : 0,
        .enable = argc > 1 ? arg_bool(argv[1]) : 1,
    };

    if (!request(KVMI_VM_CONTROL_EVENTS, &r, sizeof(r), NULL, NULL))
        printf("vm event %u %s\n", r.event_id, r.enable ? "enabled" : "disabled");
}

static void cmd_pause(int argc, char **argv)
{
    struct kvmi_vm_pause_vcpu r = {
        .vcpu = argc > 0 ? arg_u64(argv[0]) : 0,
        .wait = argc > 1 ? arg_bool(argv[1]) : 1,
    };

    if (!request(KVMI_VM_PAUSE_VCPU, &r, sizeof(r), NULL, NULL))
        printf("pause requested for vcpu %u\n", r.vcpu);
}

static void cmd_cleanup(int argc, char **argv)
{
    struct kvmi_vm_control_cleanup r = {
        .enable = argc > 0 ? arg_bool(argv[0]) : 1,
    };

    if (!request(KVMI_VM_CONTROL_CLEANUP, &r, sizeof(r), NULL, NULL))
        printf("cleanup %s\n", r.enable ? "enabled" : "disabled");
}

static void hexdump(const uint8_t *data, size_t size)
{
    size_t i, j;

    for (i = 0; i < size; i += 16) {
        printf("%08zx  ", i);
        for (j = 0; j < 16; j++) {
            if (i + j < size)
                printf("%02x ", data[i + j]);
            else
                printf("   ");
        }
        printf(" |");
        for (j = 0; j < 16 && i + j < size; j++)
            printf("%c", data[i + j] >= 0x20 && data[i + j] < 0x7f ?
                         data[i + j] : '.');
        printf("|\n");
    }
}

static void cmd_read_physical(int argc, char **argv)
{
    uint64_t gpa = argc > 0 ? arg_u64(argv[0]) : 0;
    uint64_t size = argc > 1 ? arg_u64(argv[1]) : 64;
    uint8_t *buf;

    if (size > UINT16_MAX)
        size = UINT16_MAX;

    buf = malloc(4096);
    if (!buf)
        return;

    while (size) {
        struct kvmi_vm_read_physical req = {
            .gpa = gpa,
            .size = size > 4096 - (gpa & 4095) ? 4096 - (gpa & 4095) : size,
        };
        size_t got = req.size;

        if (request(KVMI_VM_READ_PHYSICAL, &req, sizeof(req), buf, &got)) {
            free(buf);
            return;
        }
        if (!got) {
            fprintf(stderr, "empty physical-read reply\n");
            free(buf);
            return;
        }
        hexdump(buf, got);
        gpa += got;
        size -= got;
        if (!got)
            break;
    }
    free(buf);
}

static int hex_to_bytes(const char *str, uint8_t *out, size_t max)
{
    size_t len = strlen(str);
    size_t i;

    if (len % 2)
        return -1;
    if (len / 2 > max)
        return -1;

    for (i = 0; i < len / 2; i++) {
        unsigned int byte;

        if (sscanf(str + 2 * i, "%2x", &byte) != 1)
            return -1;
        out[i] = byte;
    }
    return len / 2;
}

static void cmd_write_physical(int argc, char **argv)
{
    uint64_t gpa = argc > 0 ? arg_u64(argv[0]) : 0;
    uint8_t data[4096];
    struct kvmi_vm_write_physical *req;
    size_t req_size, data_size;
    int n;

    if (argc < 2) {
        printf("usage: write-physical GPA HEXBYTES\n");
        return;
    }

    n = hex_to_bytes(argv[1], data, sizeof(data));
    if (n < 0) {
        printf("invalid hex data\n");
        return;
    }
    data_size = n;
    req_size = sizeof(*req) + data_size;
    if (data_size > UINT16_MAX - sizeof(*req)) {
        printf("data too large\n");
        return;
    }

    req = calloc(1, req_size);
    if (!req)
        return;
    req->gpa = gpa;
    req->size = data_size;
    memcpy(req->data, data, data_size);

    if (!request(KVMI_VM_WRITE_PHYSICAL, req, req_size, NULL, NULL))
        printf("wrote %zu bytes at 0x%" PRIx64 "\n", data_size, gpa);
    free(req);
}

static void do_page_access(unsigned short view, int argc, char **argv)
{
    struct kvmi_page_access_entry entries[16];
    struct kvmi_vm_set_page_access *req;
    size_t req_size;
    int count = 0, i;

    for (i = 0; i < argc && count < (int)ARRAY_SIZE(entries); i++) {
        char *sep = strchr(argv[i], ':');
        unsigned int access = 0;
        const char *a;

        if (!sep) {
            printf("expected GPA:ACCESS\n");
            return;
        }
        *sep = 0;
        a = sep + 1;
        if (strchr(a, 'r') || strchr(a, 'R'))
            access |= KVMI_PAGE_ACCESS_R;
        if (strchr(a, 'w') || strchr(a, 'W'))
            access |= KVMI_PAGE_ACCESS_W;
        if (strchr(a, 'x') || strchr(a, 'X'))
            access |= KVMI_PAGE_ACCESS_X;
        entries[count].gpa = arg_u64(argv[i]);
        entries[count].access = access;
        count++;
    }

    req_size = sizeof(*req) + count * sizeof(entries[0]);
    req = calloc(1, req_size);
    if (!req)
        return;
    req->count = count;
    req->view = view;
    memcpy(req->entries, entries, count * sizeof(entries[0]));

    if (!request(KVMI_VM_SET_PAGE_ACCESS, req, req_size, NULL, NULL))
        printf("access restrictions updated for %d page(s) in view %u\n",
               count, view);
    free(req);
}

static void cmd_page_access(int argc, char **argv)
{
    do_page_access(0, argc, argv);
}

static void cmd_page_access_view(int argc, char **argv)
{
    if (argc < 2) {
        printf("usage: page-access-view VIEW GPA:rwx [GPA:rwx..]\n");
        return;
    }
    do_page_access(arg_u64(argv[0]), argc - 1, argv + 1);
}

static void cmd_create_view(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    struct kvmi_vm_create_view_reply r = {};
    size_t size = sizeof(r);

    if (!request(KVMI_VM_CREATE_VIEW, NULL, 0, &r, &size))
        printf("created view %u\n", r.view);
}

static void cmd_destroy_view(int argc, char **argv)
{
    struct kvmi_vm_destroy_view req = {
        .view = argc > 0 ? arg_u64(argv[0]) : 0,
    };

    if (!request(KVMI_VM_DESTROY_VIEW, &req, sizeof(req), NULL, NULL))
        printf("destroyed view %u\n", req.view);
}

static void cmd_switch_view(int argc, char **argv)
{
    struct {
        struct kvmi_vcpu_hdr hdr;
        struct kvmi_vcpu_switch_view cmd;
    } req = {
        .hdr.vcpu = argc > 0 ? arg_u64(argv[0]) : 0,
        .cmd.view = argc > 1 ? arg_u64(argv[1]) : 0,
    };

    if (!request(KVMI_VCPU_SWITCH_VIEW, &req, sizeof(req), NULL, NULL))
        printf("vcpu %u switched to view %u\n", req.hdr.vcpu, req.cmd.view);
}

static void cmd_get_view(int argc, char **argv)
{
    struct {
        struct kvmi_vcpu_hdr hdr;
    } req = {
        .hdr.vcpu = argc > 0 ? arg_u64(argv[0]) : 0,
    };
    struct kvmi_vcpu_get_view_reply r = {};
    size_t size = sizeof(r);

    if (!request(KVMI_VCPU_GET_VIEW, &req, sizeof(req), &r, &size))
        printf("vcpu %u is in view %u\n", req.hdr.vcpu, r.view);
}

static void cmd_control_view(int argc, char **argv)
{
    struct {
        struct kvmi_vcpu_hdr hdr;
        struct kvmi_vcpu_control_view cmd;
    } req = {
        .hdr.vcpu = argc > 0 ? arg_u64(argv[0]) : 0,
        .cmd = {
            .view = argc > 1 ? arg_u64(argv[1]) : 0,
            .visible = argc > 2 ? arg_bool(argv[2]) : 1,
        },
    };

    if (!request(KVMI_VCPU_CONTROL_VIEW, &req, sizeof(req), NULL, NULL))
        printf("vcpu %u view %u is now %s\n", req.hdr.vcpu, req.cmd.view,
               req.cmd.visible ? "visible" : "hidden");
}

static void cmd_vcpu_info(int argc, char **argv)
{
    struct kvmi_vcpu_hdr req = { .vcpu = argc > 0 ? arg_u64(argv[0]) : 0 };
    struct kvmi_vcpu_get_info_reply r;
    size_t size = sizeof(r);

    if (request(KVMI_VCPU_GET_INFO, &req, sizeof(req), &r, &size))
        return;
    CHECK_REPLY_SIZE(size, sizeof(r));
    printf("tsc_speed=%" PRIu64 "\n", (uint64_t)r.tsc_speed);
}

static void cmd_vcpu_event(int argc, char **argv)
{
    struct {
        struct kvmi_vcpu_hdr hdr;
        struct kvmi_vcpu_control_events ev;
    } req = {
        .hdr.vcpu = argc > 0 ? arg_u64(argv[0]) : 0,
        .ev = {
            .event_id = argc > 1 ? arg_u64(argv[1]) : 0,
            .enable = argc > 2 ? arg_bool(argv[2]) : 1,
        },
    };

    if (!request(KVMI_VCPU_CONTROL_EVENTS, &req, sizeof(req), NULL, NULL))
        printf("vcpu %u event %u %s\n", req.hdr.vcpu, req.ev.event_id,
               req.ev.enable ? "enabled" : "disabled");
}

static void cmd_registers(int argc, char **argv)
{
    struct {
        struct kvmi_vcpu_hdr hdr;
        struct kvmi_vcpu_get_registers regs;
    } req = { .hdr.vcpu = argc > 0 ? arg_u64(argv[0]) : 0 };
    const struct kvmi_vcpu_get_registers_reply *r;
    uint8_t buf[MAX_MSG_SIZE];
    size_t size = sizeof(buf);

    if (request(KVMI_VCPU_GET_REGISTERS, &req, sizeof(req), buf, &size))
        return;

    CHECK_REPLY_SIZE(size, offsetof(struct kvmi_vcpu_get_registers_reply, sregs) +
                           sizeof(struct kvm_sregs));

    r = (const void *)buf;
    printf("mode=%u rip=0x%" PRIx64 " rsp=0x%" PRIx64 " rflags=0x%" PRIx64 "\n",
           r->mode, (uint64_t)r->regs.rip, (uint64_t)r->regs.rsp,
           (uint64_t)r->regs.rflags);
    printf("cr0=0x%" PRIx64 " cr2=0x%" PRIx64 " cr3=0x%" PRIx64
           " cr4=0x%" PRIx64 " efer=0x%" PRIx64 "\n",
           (uint64_t)r->sregs.cr0, (uint64_t)r->sregs.cr2,
           (uint64_t)r->sregs.cr3, (uint64_t)r->sregs.cr4,
           (uint64_t)r->sregs.efer);
    printf("rax=0x%" PRIx64 " rbx=0x%" PRIx64 " rcx=0x%" PRIx64
           " rdx=0x%" PRIx64 "\n",
           (uint64_t)r->regs.rax, (uint64_t)r->regs.rbx,
           (uint64_t)r->regs.rcx, (uint64_t)r->regs.rdx);
}

static void cmd_set_register(int argc, char **argv)
{
    static const struct {
        const char *name;
        size_t offset;
    } fields[] = {
#define REG(f) { #f, offsetof(struct kvm_regs, f) }
        REG(rax), REG(rbx), REG(rcx), REG(rdx), REG(rsi), REG(rdi),
        REG(rsp), REG(rbp), REG(r8), REG(r9), REG(r10), REG(r11),
        REG(r12), REG(r13), REG(r14), REG(r15), REG(rip), REG(rflags),
#undef REG
    };
    struct {
        struct kvmi_vcpu_hdr hdr;
        struct kvmi_vcpu_get_registers regs;
    } get = { .hdr.vcpu = argc > 0 ? arg_u64(argv[0]) : 0 };
    struct {
        struct kvmi_vcpu_hdr hdr;
        struct kvm_regs regs;
    } set = { .hdr.vcpu = argc > 0 ? arg_u64(argv[0]) : 0 };
    uint8_t buf[MAX_MSG_SIZE];
    size_t size = sizeof(buf), i;

    if (argc < 3) {
        printf("usage: set-register VCPU REG VALUE\n");
        return;
    }

    if (request(KVMI_VCPU_GET_REGISTERS, &get, sizeof(get), buf, &size))
        return;
    CHECK_REPLY_SIZE(size, offsetof(struct kvmi_vcpu_get_registers_reply, sregs) +
                           sizeof(struct kvm_sregs));
    memcpy(&set.regs,
           buf + offsetof(struct kvmi_vcpu_get_registers_reply, regs),
           sizeof(set.regs));

    for (i = 0; i < ARRAY_SIZE(fields); i++) {
        if (!strcmp(fields[i].name, argv[1])) {
            *(uint64_t *)((uint8_t *)&set.regs + fields[i].offset) =
                arg_u64(argv[2]);
            break;
        }
    }
    if (i == ARRAY_SIZE(fields)) {
        printf("unknown register '%s'\n", argv[1]);
        return;
    }

    if (!request(KVMI_VCPU_SET_REGISTERS, &set, sizeof(set), NULL, NULL))
        printf("registers updated\n");
}

static void cmd_cpuid(int argc, char **argv)
{
    struct {
        struct kvmi_vcpu_hdr hdr;
        struct kvmi_vcpu_get_cpuid cpuid;
    } req = {
        .hdr.vcpu = argc > 0 ? arg_u64(argv[0]) : 0,
        .cpuid = {
            .function = argc > 1 ? arg_u64(argv[1]) : 0,
            .index = argc > 2 ? arg_u64(argv[2]) : 0,
        },
    };
    struct kvmi_vcpu_get_cpuid_reply r;
    size_t size = sizeof(r);

    if (request(KVMI_VCPU_GET_CPUID, &req, sizeof(req), &r, &size))
        return;
    CHECK_REPLY_SIZE(size, sizeof(r));
    printf("eax=0x%x ebx=0x%x ecx=0x%x edx=0x%x\n",
           r.eax, r.ebx, r.ecx, r.edx);
}

static void cmd_cr(int argc, char **argv)
{
    struct {
        struct kvmi_vcpu_hdr hdr;
        struct kvmi_vcpu_control_cr cr;
    } req = {
        .hdr.vcpu = argc > 0 ? arg_u64(argv[0]) : 0,
        .cr = {
            .cr = argc > 1 ? arg_u64(argv[1]) : 3,
            .enable = argc > 2 ? arg_bool(argv[2]) : 1,
        },
    };

    if (!request(KVMI_VCPU_CONTROL_CR, &req, sizeof(req), NULL, NULL))
        printf("CR%u interception %s\n", req.cr.cr,
               req.cr.enable ? "enabled" : "disabled");
}

static void cmd_inject(int argc, char **argv)
{
    struct {
        struct kvmi_vcpu_hdr hdr;
        struct kvmi_vcpu_inject_exception exc;
    } req = {
        .hdr.vcpu = argc > 0 ? arg_u64(argv[0]) : 0,
        .exc = {
            .nr = argc > 1 ? arg_u64(argv[1]) : 0,
            .error_code = argc > 2 ? arg_u64(argv[2]) : 0,
            .address = argc > 3 ? arg_u64(argv[3]) : 0,
        },
    };

    if (!request(KVMI_VCPU_INJECT_EXCEPTION, &req, sizeof(req), NULL, NULL))
        printf("exception %u injected\n", req.exc.nr);
}

static void cmd_xcr(int argc, char **argv)
{
    struct {
        struct kvmi_vcpu_hdr hdr;
        struct kvmi_vcpu_get_xcr xcr;
    } req = {
        .hdr.vcpu = argc > 0 ? arg_u64(argv[0]) : 0,
        .xcr = { .xcr = argc > 1 ? arg_u64(argv[1]) : 0 },
    };
    struct kvmi_vcpu_get_xcr_reply r;
    size_t size = sizeof(r);

    if (request(KVMI_VCPU_GET_XCR, &req, sizeof(req), &r, &size))
        return;
    CHECK_REPLY_SIZE(size, sizeof(r));
    printf("xcr%u=0x%" PRIx64 "\n", req.xcr.xcr, (uint64_t)r.value);
}

static void cmd_xsave(int argc, char **argv)
{
    struct kvmi_vcpu_hdr req = { .vcpu = argc > 0 ? arg_u64(argv[0]) : 0 };
    struct kvm_xsave xsave;
    const char *path = argc > 1 ? argv[1] : "/tmp/xsave.bin";
    size_t size = sizeof(xsave);
    FILE *f;

    if (request(KVMI_VCPU_GET_XSAVE, &req, sizeof(req), &xsave, &size))
        return;
    if (!size) {
        printf("empty KVMI reply\n");
        return;
    }

    f = fopen(path, "wb");
    if (!f) {
        perror(path);
        return;
    }
    fwrite(&xsave, 1, size, f);
    fclose(f);
    printf("xsave saved to %s (%zu bytes)\n", path, size);
}

static void cmd_set_xsave(int argc, char **argv)
{
    struct {
        struct kvmi_vcpu_hdr hdr;
        struct kvm_xsave xsave;
    } req = { .hdr.vcpu = argc > 0 ? arg_u64(argv[0]) : 0 };
    FILE *f;

    if (argc < 2) {
        printf("usage: set-xsave VCPU FILE\n");
        return;
    }
    f = fopen(argv[1], "rb");
    if (!f) {
        perror(argv[1]);
        return;
    }
    if (fread(&req.xsave, 1, sizeof(req.xsave), f) != sizeof(req.xsave)) {
        printf("short read\n");
        fclose(f);
        return;
    }
    fclose(f);

    if (!request(KVMI_VCPU_SET_XSAVE, &req, sizeof(req), NULL, NULL))
        printf("xsave restored\n");
}

static void cmd_mtrr(int argc, char **argv)
{
    struct {
        struct kvmi_vcpu_hdr hdr;
        struct kvmi_vcpu_get_mtrr_type mtrr;
    } req = {
        .hdr.vcpu = argc > 0 ? arg_u64(argv[0]) : 0,
        .mtrr.gpa = argc > 1 ? arg_u64(argv[1]) : 0,
    };
    struct kvmi_vcpu_get_mtrr_type_reply r;
    size_t size = sizeof(r);

    if (request(KVMI_VCPU_GET_MTRR_TYPE, &req, sizeof(req), &r, &size))
        return;
    CHECK_REPLY_SIZE(size, sizeof(r));
    printf("mtrr type=%u\n", r.type);
}

static void cmd_msr(int argc, char **argv)
{
    struct {
        struct kvmi_vcpu_hdr hdr;
        struct kvmi_vcpu_control_msr msr;
    } req = {
        .hdr.vcpu = argc > 0 ? arg_u64(argv[0]) : 0,
        .msr = {
            .msr = argc > 1 ? arg_u64(argv[1]) : 0,
            .enable = argc > 2 ? arg_bool(argv[2]) : 1,
        },
    };

    if (!request(KVMI_VCPU_CONTROL_MSR, &req, sizeof(req), NULL, NULL))
        printf("MSR 0x%x interception %s\n", req.msr.msr,
               req.msr.enable ? "enabled" : "disabled");
}

static void cmd_singlestep(int argc, char **argv)
{
    struct {
        struct kvmi_vcpu_hdr hdr;
        struct kvmi_vcpu_control_singlestep ss;
    } req = {
        .hdr.vcpu = argc > 0 ? arg_u64(argv[0]) : 0,
        .ss.enable = argc > 1 ? arg_bool(argv[1]) : 1,
    };

    if (!request(KVMI_VCPU_CONTROL_SINGLESTEP, &req, sizeof(req), NULL, NULL))
        printf("singlestep %s\n", req.ss.enable ? "enabled" : "disabled");
}

static void cmd_translate(int argc, char **argv)
{
    struct {
        struct kvmi_vcpu_hdr hdr;
        struct kvmi_vcpu_translate_gva gva;
    } req = {
        .hdr.vcpu = argc > 0 ? arg_u64(argv[0]) : 0,
        .gva.gva = argc > 1 ? arg_u64(argv[1]) : 0,
    };
    struct kvmi_vcpu_translate_gva_reply r;
    size_t size = sizeof(r);

    if (request(KVMI_VCPU_TRANSLATE_GVA, &req, sizeof(req), &r, &size))
        return;
    CHECK_REPLY_SIZE(size, sizeof(r));
    if (r.gpa == UNMAPPED_GVA)
        printf("gva 0x%" PRIx64 " is not mapped\n", (uint64_t)req.gva.gva);
    else
        printf("gva 0x%" PRIx64 " -> gpa 0x%" PRIx64 "\n",
               (uint64_t)req.gva.gva, (uint64_t)r.gpa);
}

static void cmd_arch(int argc, char **argv)
{
    show_arch = argc > 0 ? arg_bool(argv[0]) : !show_arch;
    printf("verbose event state %s\n", show_arch ? "on" : "off");
}

static void cmd_quit(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    connected = false;
}

struct command {
    const char *name;
    const char *args;
    const char *help;
    void (*fct)(int argc, char **argv);
};

static const struct command commands[] = {
    { "version",       "",                    "KVMI_GET_VERSION", cmd_version },
    { "info",          "",                    "KVMI_VM_GET_INFO", cmd_info },
    { "check-command", "ID",                  "KVMI_VM_CHECK_COMMAND", cmd_check_command },
    { "check-event",   "ID",                  "KVMI_VM_CHECK_EVENT", cmd_check_event },
    { "control-event", "ID ON|OFF",           "KVMI_VM_CONTROL_EVENTS", cmd_control_event },
    { "pause",         "VCPU [WAIT]",         "KVMI_VM_PAUSE_VCPU", cmd_pause },
    { "cleanup",       "ON|OFF",              "KVMI_VM_CONTROL_CLEANUP", cmd_cleanup },
    { "read-physical", "GPA SIZE",            "KVMI_VM_READ_PHYSICAL", cmd_read_physical },
    { "write-physical","GPA HEXBYTES",        "KVMI_VM_WRITE_PHYSICAL", cmd_write_physical },
    { "page-access",   "GPA:rwx [GPA:rwx..]", "KVMI_VM_SET_PAGE_ACCESS", cmd_page_access },
    { "page-access-view", "VIEW GPA:rwx..",  "KVMI_VM_SET_PAGE_ACCESS (view)", cmd_page_access_view },
    { "create-view",   "",                   "KVMI_VM_CREATE_VIEW", cmd_create_view },
    { "destroy-view",  "VIEW",               "KVMI_VM_DESTROY_VIEW", cmd_destroy_view },
    { "switch-view",   "VCPU VIEW",          "KVMI_VCPU_SWITCH_VIEW", cmd_switch_view },
    { "get-view",      "VCPU",               "KVMI_VCPU_GET_VIEW", cmd_get_view },
    { "control-view",  "VCPU VIEW ON|OFF",   "KVMI_VCPU_CONTROL_VIEW", cmd_control_view },
    { "vcpu-info",     "VCPU",                "KVMI_VCPU_GET_INFO", cmd_vcpu_info },
    { "vcpu-event",    "VCPU EVENT ON|OFF",   "KVMI_VCPU_CONTROL_EVENTS", cmd_vcpu_event },
    { "registers",     "VCPU",                "KVMI_VCPU_GET_REGISTERS", cmd_registers },
    { "set-register",  "VCPU REG VALUE",      "KVMI_VCPU_SET_REGISTERS", cmd_set_register },
    { "cpuid",         "VCPU FUNC IDX",       "KVMI_VCPU_GET_CPUID", cmd_cpuid },
    { "cr",            "VCPU CR ON|OFF",      "KVMI_VCPU_CONTROL_CR", cmd_cr },
    { "inject",        "VCPU NR [ERR] [ADDR]","KVMI_VCPU_INJECT_EXCEPTION", cmd_inject },
    { "xcr",           "VCPU XCR",            "KVMI_VCPU_GET_XCR", cmd_xcr },
    { "xsave",         "VCPU [FILE]",         "KVMI_VCPU_GET_XSAVE", cmd_xsave },
    { "set-xsave",     "VCPU FILE",           "KVMI_VCPU_SET_XSAVE", cmd_set_xsave },
    { "mtrr",          "VCPU GPA",            "KVMI_VCPU_GET_MTRR_TYPE", cmd_mtrr },
    { "msr",           "VCPU MSR ON|OFF",     "KVMI_VCPU_CONTROL_MSR", cmd_msr },
    { "singlestep",    "VCPU ON|OFF",         "KVMI_VCPU_CONTROL_SINGLESTEP", cmd_singlestep },
    { "translate",     "VCPU GVA",            "KVMI_VCPU_TRANSLATE_GVA", cmd_translate },
    { "arch",          "[ON|OFF]",            "toggle verbose event state", cmd_arch },
    { "help",          "",                    "this help", NULL },
    { "quit",          "",                    "close the connection", cmd_quit },
};

static void cmd_help(int argc, char **argv);

static void execute_line(char *line)
{
    char *argv[32];
    int argc = 0;
    char *save = NULL;
    char *tok;
    size_t i;

    for (tok = strtok_r(line, " \t\r\n", &save);
         tok && argc < (int)ARRAY_SIZE(argv);
         tok = strtok_r(NULL, " \t\r\n", &save))
        argv[argc++] = tok;

    if (!argc)
        return;

    for (i = 0; i < ARRAY_SIZE(commands); i++) {
        if (strcmp(commands[i].name, argv[0]))
            continue;
        if (!strcmp(argv[0], "help"))
            cmd_help(argc - 1, argv + 1);
        else
            commands[i].fct(argc - 1, argv + 1);
        return;
    }

    printf("unknown command '%s' (try help)\n", argv[0]);
}

static void cmd_help(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    size_t i;

    for (i = 0; i < ARRAY_SIZE(commands); i++)
        printf("  %-16s %-20s %s\n", commands[i].name, commands[i].args,
               commands[i].help);
}

static int listen_on(const char *spec)
{
    if (!strncmp(spec, "unix:", 5)) {
        struct sockaddr_un sa = { .sun_family = AF_UNIX };
        const char *path = spec + 5;
        int fd;

        if (strlen(path) >= sizeof(sa.sun_path)) {
            fprintf(stderr, "socket path too long\n");
            return -1;
        }
        memcpy(sa.sun_path, path, strlen(path) + 1);
        unlink(path);
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0)
            return -1;
        if (bind(fd, (void *)&sa, sizeof(sa)) || listen(fd, 1)) {
            close(fd);
            return -1;
        }
        chmod(path, 0700);
        return fd;
    }

    if (!strncmp(spec, "tcp:", 4)) {
        char *copy = strdup(spec + 4);
        char *host, *port;
        struct sockaddr_in sa = { .sin_family = AF_INET };
        int fd, one = 1;

        if (!copy)
            return -1;
        host = copy;
        port = strrchr(copy, ':');
        if (!port) {
            free(copy);
            return -1;
        }
        *port++ = 0;
        if (!*host)
            host = "127.0.0.1";
        sa.sin_port = htons(atoi(port));
        if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
            free(copy);
            return -1;
        }
        fd = socket(AF_INET, SOCK_STREAM, 0);
        free(copy);
        if (fd < 0)
            return -1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(fd, (void *)&sa, sizeof(sa)) || listen(fd, 1)) {
            close(fd);
            return -1;
        }
        return fd;
    }

    fprintf(stderr, "invalid address '%s'\n", spec);
    return -1;
}

int main(int argc, char **argv)
{
    const char *spec = argc > 1 ? argv[1] : "tcp:127.0.0.1:4444";
    int lfd;
    char line[1024];

    lfd = listen_on(spec);
    if (lfd < 0) {
        fprintf(stderr, "cannot listen on %s\n", spec);
        return 1;
    }
    printf("waiting for QEMU on %s\n", spec);

    kvmi_fd = accept(lfd, NULL, NULL);
    close(lfd);
    if (kvmi_fd < 0) {
        perror("accept");
        return 1;
    }
    printf("QEMU connected\n");

    if (handshake()) {
        fprintf(stderr, "handshake failed\n");
        return 1;
    }
    connected = true;

    /* wait for QEMU to finish hooking KVM and enabling events */
    usleep(200000);

    while (connected) {
        struct pollfd pfd[2] = {
            { .fd = STDIN_FILENO, .events = POLLIN },
            { .fd = kvmi_fd, .events = POLLIN },
        };
        int ret;

        printf("kvmi> ");
        fflush(stdout);

        ret = poll(pfd, 2, -1);
        if (ret < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        if (pfd[1].revents) {
            struct kvmi_msg_hdr hdr;
            uint8_t buf[MAX_MSG_SIZE];

            if (read_message(&hdr, buf, sizeof(buf))) {
                printf("connection closed\n");
                break;
            }
            if (hdr.id == KVMI_VM_EVENT || hdr.id == KVMI_VCPU_EVENT)
                print_event(&hdr, buf);
            else
                printf("unexpected message id=%u seq=%u\n", hdr.id, hdr.seq);
        }

        if (pfd[0].revents) {
            if (!fgets(line, sizeof(line), stdin))
                break;
            execute_line(line);
        }
    }

    close(kvmi_fd);
    printf("done\n");
    return 0;
}
