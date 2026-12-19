// KVMI end-to-end test for the ported QEMU.
// - listens on /tmp/vmi.sock (QEMU's introspection chardev connects)
// - performs the QEMU <-> introspection tool handshake
// - launches the inner QEMU with KVMI enabled
// - checks KVMI_GET_VERSION served by the KVMI kernel
// - issues QMP "stop", expects the KVMI_VM_EVENT_UNHOOK event and closes
//   the socket (the documented "OK to proceed"), then expects the QMP reply

#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define VMI_SOCK "/tmp/vmi.sock"
#define QMP_SOCK "/tmp/qmp.sock"

struct msg_hdr {
    uint16_t id;
    uint16_t size;
    uint32_t seq;
} __attribute__((packed));

struct error_code {
    int32_t err;
    uint32_t padding;
};

struct kvmi_features {
    uint8_t singlestep;
    uint8_t padding[7];
};

struct get_version_reply {
    uint32_t version;
    uint32_t max_msg_size;
    struct kvmi_features features;
};

struct event_hdr {
    uint16_t event;
    uint16_t padding[3];
};

static int read_full(int fd, void *buf, size_t len)
{
    size_t done = 0;

    while (done < len) {
        ssize_t r = read(fd, (char *)buf + done, len - done);

        if (r <= 0)
            return -1;
        done += r;
    }
    return 0;
}

static int write_full(int fd, const void *buf, size_t len)
{
    size_t done = 0;

    while (done < len) {
        ssize_t r = write(fd, (const char *)buf + done, len - done);

        if (r <= 0)
            return -1;
        done += r;
    }
    return 0;
}

static int wait_readable(int fd, int ms)
{
    struct pollfd p = { .fd = fd, .events = POLLIN };

    return poll(&p, 1, ms);
}

static int vmi_handshake(int fd)
{
    uint32_t size;
    char *buf;
    struct {
        uint32_t struct_size;
        uint8_t cookie_hash[20];
    } from = { .struct_size = 24 };
    uint8_t uuid[16];
    char name[65] = { 0 };
    uint64_t max_gpa;

    if (read_full(fd, &size, sizeof(size)))
        return -1;

    printf("VMI handshake: struct_size=%u\n", size);
    if (size < 24 || size > 4096)
        return -1;

    buf = calloc(1, size);
    if (!buf)
        return -1;
    memcpy(buf, &size, sizeof(size));
    if (read_full(fd, buf + sizeof(size), size - sizeof(size))) {
        free(buf);
        return -1;
    }

    memcpy(uuid, buf + 4, 16);
    /* the name field ends at offset 96 */
    if (size >= 96)
        memcpy(name, buf + 32, 64);
    /* max_gpa follows the name in the current structure */
    max_gpa = 0;
    if (size >= 104)
        memcpy(&max_gpa, buf + 96, 8);
    printf("VMI handshake: name='%s' max_gpa=0x%llx\n", name,
           (unsigned long long)max_gpa);
    free(buf);

    /* no key was configured: the cookie hash is all zeroes */
    return write_full(fd, &from, sizeof(from));
}

static int kvmi_get_version(int fd)
{
    struct msg_hdr h = { .id = 2, .size = 0, .seq = 1 };
    struct msg_hdr rh;
    struct error_code ec;
    struct get_version_reply r;

    if (write_full(fd, &h, sizeof(h)))
        return -1;

    if (read_full(fd, &rh, sizeof(rh)))
        return -1;

    printf("KVMI reply: id=%u size=%u seq=%u\n", rh.id, rh.size, rh.seq);
    if (rh.id != h.id || rh.seq != h.seq ||
        rh.size != sizeof(ec) + sizeof(r))
        return -1;

    if (read_full(fd, &ec, sizeof(ec)))
        return -1;
    if (ec.err) {
        printf("KVMI GET_VERSION error: %d\n", ec.err);
        return -1;
    }

    if (read_full(fd, &r, sizeof(r)))
        return -1;

    printf("KVMI version=%u max_msg_size=%u singlestep=%u\n",
           r.version, r.max_msg_size, r.features.singlestep);

    return r.version == 1 ? 0 : -1;
}


static int kvmi_control_event(int fd, uint16_t event_id, uint8_t enable,
                              uint32_t seq)
{
    struct {
        uint16_t event_id;
        uint8_t enable;
        uint8_t padding1;
        uint32_t padding2;
    } __attribute__((packed)) req = { event_id, enable, 0, 0 };
    struct msg_hdr h = { .id = 10, .size = sizeof(req), .seq = seq };
    struct msg_hdr rh;
    struct error_code ec;

    if (write_full(fd, &h, sizeof(h)) || write_full(fd, &req, sizeof(req)))
        return -1;

    if (read_full(fd, &rh, sizeof(rh)) || rh.id != h.id || rh.seq != seq ||
        rh.size != sizeof(ec))
        return -1;
    if (read_full(fd, &ec, sizeof(ec)) || ec.err)
        return -1;

    printf("KVMI control event %u enable=%u: ok\n", event_id, enable);
    return 0;
}

static int qmp_open(void)
{
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    int i, fd;

    if (snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", QMP_SOCK) >=
        (int)sizeof(sa.sun_path))
        return -1;

    for (i = 0; i < 50; i++) {
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd >= 0 && connect(fd, (void *)&sa, sizeof(sa)) == 0)
            return fd;
        if (fd >= 0)
            close(fd);
        usleep(100000);
    }
    return -1;
}

static int qmp_read_line(int fd, char *buf, size_t len, int timeout_ms)
{
    size_t done = 0;

    while (done + 1 < len) {
        ssize_t r;

        if (wait_readable(fd, timeout_ms) <= 0)
            return -1;
        do {
            r = read(fd, buf + done, 1);
        } while (r < 0 && errno == EINTR);
        if (r != 1)
            return -1;
        if (buf[done] == '\n')
            break;
        done++;
    }
    buf[done] = 0;
    return 0;
}

/* skip the greeting and asynchronous events until a command reply */
static int qmp_read_reply(int fd, char *buf, size_t len, int timeout_ms)
{
    for (;;) {
        if (qmp_read_line(fd, buf, len, timeout_ms))
            return -1;
        if (strstr(buf, "\"return\"") || strstr(buf, "\"error\""))
            return 0;
    }
}

static int qmp_send(int fd, const char *cmd)
{
    printf("QMP > %s\n", cmd);
    return write_full(fd, cmd, strlen(cmd)) || write_full(fd, "\n", 1);
}

static pid_t spawn_qemu(void)
{
    pid_t pid = fork();

    if (pid == 0) {
        execl("/usr/bin/qemu-system-x86_64", "qemu-system-x86_64",
              "-M", "microvm,accel=kvm", "-cpu", "host",
              "-m", "256M", "-smp", "2", "-S",
              "-display", "none", "-nodefaults", "-no-user-config",
              "-L", "/usr/share/qemu",
              "-chardev", "socket,id=vc,path=" VMI_SOCK ",reconnect-ms=10000",
              "-object", "introspection,id=vmi0,chardev=vc",
              "-qmp", "unix:" QMP_SOCK ",server=on,wait=off",
              NULL);
        _exit(127);
    }
    return pid;
}

int main(void)
{
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    struct msg_hdr eh;
    struct event_hdr ev;
    char line[4096];
    pid_t qemu;
    int lfd = -1, vfd = -1, qfd = -1, ret = -1;

    setvbuf(stdout, NULL, _IONBF, 0);

    unlink(VMI_SOCK);
    unlink(QMP_SOCK);

    lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", VMI_SOCK);
    if (lfd < 0 || bind(lfd, (void *)&sa, sizeof(sa)) || listen(lfd, 1)) {
        perror("listen");
        return 1;
    }

    qemu = spawn_qemu();
    if (qemu < 0) {
        perror("fork");
        goto out_kill;
    }
    printf("inner QEMU pid %d\n", qemu);

    struct pollfd pfd = { .fd = lfd, .events = POLLIN };
    if (poll(&pfd, 1, 30000) <= 0) {
        fprintf(stderr, "timed out waiting for QEMU VMI connection\n");
        goto out_kill;
    }
    vfd = accept(lfd, NULL, NULL);
    if (vfd < 0) {
        perror("accept");
        goto out_kill;
    }
    printf("accepted VMI connection\n");

    if (vmi_handshake(vfd))
        goto out_kill;

    /* give QEMU time to hook KVM and the kernel time to start its reader */
    sleep(1);

    if (kvmi_get_version(vfd))
        goto out_kill;

    /* enable the UNHOOK VM event, sent when QEMU is paused/migrated */
    if (kvmi_control_event(vfd, 0, 1, 2))
        goto out_kill;

    qfd = qmp_open();
    if (qfd < 0) {
        printf("cannot connect to QMP\n");
        goto out_kill;
    }

    if (qmp_send(qfd, "{\"execute\":\"qmp_capabilities\"}") ||
        qmp_read_reply(qfd, line, sizeof(line), 5000)) {
        printf("QMP capabilities failed\n");
        goto out_kill;
    }
    printf("QMP < %s\n", line);

    /*
     * The VM was started with -S: let it run, because a stop on an already
     * paused VM is not intercepted.
     */
    if (qmp_send(qfd, "{\"execute\":\"cont\"}") ||
        qmp_read_reply(qfd, line, sizeof(line), 5000)) {
        printf("QMP cont failed\n");
        goto out_kill;
    }
    printf("QMP < %s\n", line);

    /* "stop" is intercepted by the VMI object: the response is delayed
     * until the introspection tool has been notified (UNHOOK) */
    if (qmp_send(qfd, "{\"execute\":\"stop\"}"))
        goto out_kill;

    if (wait_readable(vfd, 5000) <= 0) {
        printf("no UNHOOK event received\n");
        goto out_kill;
    }

    if (read_full(vfd, &eh, sizeof(eh)) || read_full(vfd, &ev, sizeof(ev))) {
        printf("cannot read UNHOOK event\n");
        goto out_kill;
    }
    printf("KVMI event: id=%u size=%u event=%u\n", eh.id, eh.size, ev.event);
    if (eh.id != 0 || ev.event != 0) {
        printf("unexpected event\n");
        goto out_kill;
    }

    /* documented confirmation: closing the connection */
    printf("closing the VMI socket\n");
    close(vfd);
    vfd = -1;

    if (qmp_read_reply(qfd, line, sizeof(line), 5000)) {
        printf("no QMP response to stop\n");
        goto out_kill;
    }
    printf("QMP < %s\n", line);

    if (!strstr(line, "\"return\"")) {
        printf("QMP stop failed\n");
        goto out_kill;
    }

    printf("TEST PASSED\n");
    ret = 0;

out_kill:
    if (vfd >= 0)
        close(vfd);
    if (qfd >= 0)
        close(qfd);
    if (lfd >= 0)
        close(lfd);
    if (qemu > 0) {
        kill(qemu, SIGKILL);
        waitpid(qemu, NULL, 0);
    }
    return ret ? 1 : 0;
}
