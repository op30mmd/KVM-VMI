/* Standalone regression tests: cc -pthread -I../include -I../include/linux/x86_64 protocol.c -o protocol */
#define _GNU_SOURCE
#include <assert.h>
#include "../src/kvmi.c"

static void read_all(int fd, void *buffer, size_t size)
{
    char *p = buffer;
    while (size) {
        ssize_t n = read(fd, p, size);
        assert(n > 0);
        p += n;
        size -= n;
    }
}

static void write_all(int fd, const void *buffer, size_t size)
{
    const char *p = buffer;
    while (size) {
        ssize_t n = write(fd, p, size);
        assert(n > 0);
        p += n;
        size -= n;
    }
}

static void *physical_peer(void *opaque)
{
    int fd = *(int *)opaque;
    unsigned char msg[KVMI_MSG_SIZE], data[4096];
    unsigned long long base = 4090;
    size_t completed = 0;
    unsigned int phase = 0;
    memset(data, 0x5a, sizeof(data));
    while (phase < 2) {
        struct kvmi_msg_hdr hdr, reply;
        struct kvmi_vm_read_physical *req = (void *)msg;
        struct kvmi_error_code ec = {0};
        read_all(fd, &hdr, sizeof(hdr));
        assert(hdr.size <= sizeof(msg));
        read_all(fd, msg, hdr.size);
        assert(hdr.id == (phase ? KVMI_VM_WRITE_PHYSICAL : KVMI_VM_READ_PHYSICAL));
        assert(req->gpa == base + completed);
        assert(req->size && req->size <= 4096 - (req->gpa & 4095));
        assert(completed + req->size <= 9000);
        if (phase) {
            struct kvmi_vm_write_physical *wr = (void *)msg;
            assert(hdr.size == sizeof(*wr) + wr->size);
            assert(!memcmp(wr->data, data, wr->size));
        }
        reply = (struct kvmi_msg_hdr) { .id = hdr.id, .seq = hdr.seq,
            .size = sizeof(ec) + (phase ? 0 : req->size) };
        write_all(fd, &reply, sizeof(reply));
        write_all(fd, &ec, sizeof(ec));
        if (!phase)
            write_all(fd, data, req->size);
        completed += req->size;
        if (completed == 9000) {
            completed = 0;
            ++phase;
        }
    }
    return NULL;
}

int main(void)
{
    int fd[2];
    struct kvmi_dom dom = {0};
    struct kvmi_msg_hdr event = { .id = KVMI_VM_EVENT, .size = sizeof(struct kvmi_event_hdr), .seq = 7 };
    struct kvmi_event_hdr body = { .event = KVMI_VM_EVENT_UNHOOK };
    struct kvmi_msg_hdr reply = { .id = KVMI_VM_CONTROL_EVENTS, .size = sizeof(struct kvmi_error_code), .seq = 8 };
    struct kvmi_error_code ec = {0};
    struct kvmi_batch batch = {0};
    char payload[16] = {0};
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    dom.fd = fd[0];
    assert(!pthread_mutex_init(&dom.lock, NULL));
    assert(!pthread_mutex_init(&dom.event_lock, NULL));
    assert(write(fd[1], &event, sizeof(event)) == sizeof(event));
    assert(write(fd[1], &body, sizeof(body)) == sizeof(body));
    assert(write(fd[1], &reply, sizeof(reply)) == sizeof(reply));
    assert(write(fd[1], &ec, sizeof(ec)) == sizeof(ec));
    assert(recv_any_reply(&dom) == 0);
    assert(dom.event_count == 1 && dom.events->seq == 7);
    free(dom.events);
    dom.events = dom.event_last = NULL;
    dom.event_count = 0;
    assert(kvmi_reply_event(&dom, 1, payload, KVMI_MSG_SIZE + 1) == -1 && errno == E2BIG);
    assert(kvmi_queue_reply_event(&batch, 2, payload, KVMI_MSG_SIZE + 1) == -1 && errno == E2BIG);
    assert(batch.filled == 0);
    close(fd[0]); close(fd[1]);

    /* A malformed event followed by a reply must not consume the reply
     * as though it were the event payload a second time. */
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    dom.fd = fd[0]; dom.head = dom.tail = 0;
    event.size = 1;
    assert(write(fd[1], &event, sizeof(event)) == sizeof(event));
    assert(write(fd[1], payload, 1) == 1);
    assert(write(fd[1], &reply, sizeof(reply)) == sizeof(reply));
    assert(write(fd[1], &ec, sizeof(ec)) == sizeof(ec));
    size_t size = 0;
    assert(recv_reply_header(&dom, &reply, &size) == -1);
    assert(read(fd[1], payload, 1) == 0);
    close(fd[0]); close(fd[1]);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    dom.fd = fd[0]; dom.head = dom.tail = 0;
    pthread_t peer;
    unsigned char physical[9000];
    assert(!pthread_create(&peer, NULL, physical_peer, &fd[1]));
    assert(kvmi_read_physical(&dom, 4090, physical, sizeof(physical)) == 0);
    for (size_t i = 0; i < sizeof(physical); i++)
        assert(physical[i] == 0x5a);
    assert(kvmi_write_physical(&dom, 4090, physical, sizeof(physical)) == 0);
    assert(!pthread_join(peer, NULL));
    assert(kvmi_read_physical(&dom, UINT64_MAX, physical, 2) == -1 && errno == EINVAL);
    assert(kvmi_write_physical(&dom, 0, physical, UINT16_MAX + 1) == -1 && errno == E2BIG);
    close(fd[0]); close(fd[1]);
    pthread_mutex_destroy(&dom.lock);
    pthread_mutex_destroy(&dom.event_lock);
    return 0;
}
