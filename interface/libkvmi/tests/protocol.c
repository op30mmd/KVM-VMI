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

struct physical_case { int fd; unsigned long long base; size_t size; };
static void *physical_peer(void *opaque)
{
    struct physical_case *test = opaque;
    int fd = test->fd;
    unsigned char msg[KVMI_MSG_SIZE], data[4096];
    unsigned long long base = test->base;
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
        assert(completed + req->size <= test->size);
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
        if (completed == test->size) {
            completed = 0;
            ++phase;
        }
    }
    return NULL;
}

static void *failing_read_peer(void *opaque)
{
    int fd = *(int *)opaque;
    struct kvmi_msg_hdr hdr, reply;
    struct kvmi_vm_read_physical req;
    struct kvmi_error_code ec = {0};
    unsigned char data[6];
    memset(data, 0x5a, sizeof(data));
    read_all(fd, &hdr, sizeof(hdr));
    assert(hdr.id == KVMI_VM_READ_PHYSICAL && hdr.size == sizeof(req));
    read_all(fd, &req, sizeof(req));
    assert(req.gpa == 4090 && req.size == sizeof(data));
    reply = (struct kvmi_msg_hdr) { .id = hdr.id, .seq = hdr.seq, .size = sizeof(ec) + sizeof(data) };
    write_all(fd, &reply, sizeof(reply));
    write_all(fd, &ec, sizeof(ec));
    write_all(fd, data, sizeof(data));
    read_all(fd, &hdr, sizeof(hdr));
    read_all(fd, &req, sizeof(req));
    assert(req.gpa == 4096 && req.size == 14);
    ec.err = -KVM_ENOENT;
    reply = (struct kvmi_msg_hdr) { .id = hdr.id, .seq = hdr.seq, .size = sizeof(ec) };
    write_all(fd, &reply, sizeof(reply));
    write_all(fd, &ec, sizeof(ec));
    return NULL;
}

static void test_partial_read_failure(struct kvmi_dom *dom)
{
    int fd[2];
    pthread_t peer;
    unsigned char data[20] = {0};
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    dom->fd = fd[0]; dom->head = dom->tail = 0; dom->disconnected = false;
    assert(!pthread_create(&peer, NULL, failing_read_peer, &fd[1]));
    assert(kvmi_read_physical(dom, 4090, data, sizeof(data)) == -1 && errno == ENOENT);
    assert(!pthread_join(peer, NULL));
    for (size_t i = 0; i < sizeof(data); i++)
        assert(data[i] == (i < 6 ? 0x5a : 0));
    close(fd[0]); close(fd[1]);
}

static void *batch_error_peer(void *opaque)
{
    int fd = *(int *)opaque;
    struct kvmi_msg_hdr req[3], reply;
    struct kvmi_error_code ec;
    unsigned char body[128];
    for (unsigned int i = 0; i < 2; i++) {
        read_all(fd, &req[i], sizeof(req[i]));
        assert(req[i].id == KVMI_VM_PAUSE_VCPU && req[i].size <= sizeof(body));
        read_all(fd, body, req[i].size);
    }
    for (unsigned int i = 0; i < 2; i++) {
        reply = (struct kvmi_msg_hdr){ .id = req[i].id, .seq = req[i].seq, .size = sizeof(ec) };
        ec = (struct kvmi_error_code){ .err = i ? 0 : -KVM_EPERM };
        write_all(fd, &reply, sizeof(reply));
        write_all(fd, &ec, sizeof(ec));
    }
    read_all(fd, &req[2], sizeof(req[2]));
    assert(req[2].id == KVMI_VM_CHECK_COMMAND && req[2].size <= sizeof(body));
    read_all(fd, body, req[2].size);
    reply = (struct kvmi_msg_hdr){ .id = req[2].id, .seq = req[2].seq, .size = sizeof(ec) };
    ec = (struct kvmi_error_code){0};
    write_all(fd, &reply, sizeof(reply));
    write_all(fd, &ec, sizeof(ec));
    return NULL;
}

static void test_batch_error_recovery(struct kvmi_dom *dom)
{
    int fd[2];
    pthread_t peer;
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    dom->fd = fd[0]; dom->head = dom->tail = 0; dom->disconnected = false;
    batch_preallocated_size = sizeof(struct kvmi_batch) + 128;
    struct kvmi_batch *batch = kvmi_batch_alloc(dom);
    assert(batch);
    assert(!pthread_create(&peer, NULL, batch_error_peer, &fd[1]));
    assert(!kvmi_queue_pause_vcpu(batch, 0));
    assert(!kvmi_queue_pause_vcpu(batch, 1));
    assert(kvmi_batch_commit(batch) == -1 && errno == EPERM);
    assert(!kvmi_check_command(dom, KVMI_VM_PAUSE_VCPU));
    assert(!pthread_join(peer, NULL));
    kvmi_batch_free(batch);
    close(fd[0]); close(fd[1]);
}

static void test_physical_boundaries(struct kvmi_dom *dom)
{
    const size_t sizes[] = {1, 2, 4095, 4096, 4097, UINT16_MAX};
    const unsigned int offsets[] = {0, 1, 4095};
    unsigned char *data = malloc(UINT16_MAX);
    assert(data);
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        for (size_t j = 0; j < sizeof(offsets) / sizeof(offsets[0]); j++) {
            int fd[2];
            pthread_t peer;
            assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
            dom->fd = fd[0]; dom->head = dom->tail = 0; dom->disconnected = false;
            struct physical_case tc = { fd[1], 8192 + offsets[j], sizes[i] };
            memset(data, 0, tc.size);
            assert(!pthread_create(&peer, NULL, physical_peer, &tc));
            assert(!kvmi_read_physical(dom, tc.base, data, tc.size));
            for (size_t k = 0; k < tc.size; k++)
                assert(data[k] == 0x5a);
            assert(!kvmi_write_physical(dom, tc.base, data, tc.size));
            assert(!pthread_join(peer, NULL));
            close(fd[0]); close(fd[1]);
        }
    }
    free(data);
}

static void *views_peer(void *opaque)
{
    int fd = *(int *)opaque;
    unsigned char msg[KVMI_MSG_SIZE];
    struct kvmi_error_code ec = {0};
    unsigned int step;

    for (step = 0; step < 6; step++) {
        struct kvmi_msg_hdr hdr, reply;
        read_all(fd, &hdr, sizeof(hdr));
        assert(hdr.size <= sizeof(msg));
        read_all(fd, msg, hdr.size);
        reply = (struct kvmi_msg_hdr) { .id = hdr.id, .seq = hdr.seq,
            .size = sizeof(ec) };
        switch (step) {
        case 0: {
            assert(hdr.id == KVMI_VM_CREATE_VIEW && hdr.size == 0);
            struct kvmi_vm_create_view_reply rpl = { .view = 3 };
            reply.size += sizeof(rpl);
            write_all(fd, &reply, sizeof(reply));
            write_all(fd, &ec, sizeof(ec));
            write_all(fd, &rpl, sizeof(rpl));
            break;
        }
        case 1: {
            struct kvmi_vm_destroy_view *req = (void *)msg;
            assert(hdr.id == KVMI_VM_DESTROY_VIEW && hdr.size == sizeof(*req));
            assert(req->view == 3);
            write_all(fd, &reply, sizeof(reply));
            write_all(fd, &ec, sizeof(ec));
            break;
        }
        case 2: {
            struct kvmi_vm_set_page_access *req = (void *)msg;
            assert(hdr.id == KVMI_VM_SET_PAGE_ACCESS);
            assert(req->count == 1 && req->view == 3);
            assert(req->entries[0].gpa == 0x1000);
            assert(req->entries[0].access == 3);
            write_all(fd, &reply, sizeof(reply));
            write_all(fd, &ec, sizeof(ec));
            break;
        }
        case 3: {
            struct kvmi_vcpu_hdr *vcpu = (void *)msg;
            struct kvmi_vcpu_switch_view *req = (void *)(vcpu + 1);
            assert(hdr.id == KVMI_VCPU_SWITCH_VIEW);
            assert(hdr.size == sizeof(*vcpu) + sizeof(*req));
            assert(vcpu->vcpu == 0 && req->view == 3);
            write_all(fd, &reply, sizeof(reply));
            write_all(fd, &ec, sizeof(ec));
            break;
        }
        case 4: {
            struct kvmi_vcpu_hdr *vcpu = (void *)msg;
            struct kvmi_vcpu_get_view_reply rpl = { .view = 3 };
            assert(hdr.id == KVMI_VCPU_GET_VIEW && hdr.size == sizeof(*vcpu));
            reply.size += sizeof(rpl);
            write_all(fd, &reply, sizeof(reply));
            write_all(fd, &ec, sizeof(ec));
            write_all(fd, &rpl, sizeof(rpl));
            break;
        }
        case 5: {
            struct kvmi_vcpu_hdr *vcpu = (void *)msg;
            struct kvmi_vcpu_control_view *req = (void *)(vcpu + 1);
            assert(hdr.id == KVMI_VCPU_CONTROL_VIEW);
            assert(hdr.size == sizeof(*vcpu) + sizeof(*req));
            assert(vcpu->vcpu == 0 && req->view == 3 && req->visible == 1);
            write_all(fd, &reply, sizeof(reply));
            write_all(fd, &ec, sizeof(ec));
            break;
        }
        }
    }
    return NULL;
}

static void test_views(struct kvmi_dom *dom)
{
    int fd[2];
    pthread_t peer;
    unsigned short view = 0;
    unsigned long long gpa = 0x1000;
    unsigned char access = 3;

    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    dom->fd = fd[0]; dom->head = dom->tail = 0; dom->disconnected = false;
    assert(!pthread_create(&peer, NULL, views_peer, &fd[1]));

    assert(!kvmi_create_ept_view(dom, &view) && view == 3);
    assert(!kvmi_destroy_ept_view(dom, 3));
    assert(!kvmi_set_page_access(dom, &gpa, &access, 1, 3));
    assert(!kvmi_switch_ept_view(dom, 0, 3));
    assert(!kvmi_get_ept_view(dom, 0, &view) && view == 3);
    assert(!kvmi_control_ept_view(dom, 0, 3, true));

    assert(!pthread_join(peer, NULL));
    close(fd[0]); close(fd[1]);

    /* A view must fit in the protocol's view field. */
    assert(kvmi_set_page_access(dom, &gpa, &access, 1, KVMI_MAX_VIEWS) == -1);
    assert(errno == EINVAL);
}

static void *malformed_batch_peer(void *opaque)
{
    int fd = *(int *)opaque;
    struct kvmi_msg_hdr req, reply;
    unsigned char data[128];
    read_all(fd, &req, sizeof(req));
    assert(req.size <= sizeof(data));
    read_all(fd, data, req.size);
    reply = (struct kvmi_msg_hdr){ .id = req.id, .seq = req.seq, .size = 1 };
    unsigned char frame[sizeof(reply) + 1];
    memcpy(frame, &reply, sizeof(reply));
    frame[sizeof(reply)] = 0;
    write_all(fd, frame, sizeof(frame));
    assert(read(fd, data, 1) == 0);
    return NULL;
}

static void test_malformed_batch_disconnect(struct kvmi_dom *dom)
{
    int fd[2];
    pthread_t peer;
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    dom->fd = fd[0]; dom->head = dom->tail = 0; dom->disconnected = false;
    batch_preallocated_size = sizeof(struct kvmi_batch) + 128;
    struct kvmi_batch *batch = kvmi_batch_alloc(dom);
    assert(batch);
    assert(!pthread_create(&peer, NULL, malformed_batch_peer, &fd[1]));
    assert(!kvmi_queue_pause_vcpu(batch, 0));
    assert(kvmi_batch_commit(batch) == -1 && errno == EINVAL);
    assert(batch->filled == 0 && batch->pending_replies == 0);
    assert(!pthread_join(peer, NULL));
    kvmi_batch_free(batch);
    close(fd[0]); close(fd[1]);
}

#define BATCH_REPLIES 55
static void *batch_peer(void *opaque)
{
    int fd = *(int *)opaque;
    unsigned char data[1024];
    struct kvmi_msg_hdr hdr;
    struct kvmi_error_code ec = {0};
    struct kvmi_event_hdr event = { .event = KVMI_VM_EVENT_UNHOOK };

    read_all(fd, &hdr, sizeof(hdr));
    assert(hdr.id == KVMI_VM_PAUSE_VCPU && hdr.size <= sizeof(data));
    read_all(fd, data, hdr.size);
    struct kvmi_msg_hdr evhdr = { .id = KVMI_VM_EVENT, .seq = 4242, .size = sizeof(event) };
    write_all(fd, &evhdr, sizeof(evhdr));
    write_all(fd, &event, sizeof(event));
    struct kvmi_msg_hdr reply = { .id = hdr.id, .seq = hdr.seq, .size = sizeof(ec) };
    write_all(fd, &reply, sizeof(reply));
    write_all(fd, &ec, sizeof(ec));
    for (unsigned int i = 0; i < BATCH_REPLIES; i++) {
        read_all(fd, &hdr, sizeof(hdr));
        assert(hdr.id == KVMI_VCPU_EVENT && hdr.seq == 5000 + i && hdr.size == sizeof(data));
        read_all(fd, data, sizeof(data));
        for (size_t j = 0; j < sizeof(data); j++)
            assert(data[j] == 0xa5);
    }
    return NULL;
}

static void test_batch_flush(struct kvmi_dom *dom)
{
    int fd[2];
    pthread_t peer;
    unsigned char data[1024];
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    dom->fd = fd[0]; dom->head = dom->tail = 0;
    batch_preallocated_size = sizeof(struct kvmi_batch) + 64;
    struct kvmi_batch *batch = kvmi_batch_alloc(dom);
    assert(batch);
    memset(data, 0xa5, sizeof(data));
    assert(!pthread_create(&peer, NULL, batch_peer, &fd[1]));
    assert(!kvmi_queue_pause_vcpu(batch, 0));
    for (unsigned int i = 0; i < BATCH_REPLIES; i++)
        assert(!kvmi_queue_reply_event(batch, 5000 + i, data, sizeof(data)));
    assert(!kvmi_batch_commit(batch));
    assert(!pthread_join(peer, NULL));
    assert(dom->event_count == 1 && dom->events->seq == 4242);
    free(dom->events);
    dom->events = dom->event_last = NULL;
    dom->event_count = 0;
    kvmi_batch_free(batch);
    close(fd[0]); close(fd[1]);
}

static void test_malformed_wait_event(struct kvmi_dom *dom)
{
    int fd[2];
    char byte = 0;
    struct kvmi_msg_hdr hdr = { .id = KVMI_VCPU_EVENT, .seq = 9, .size = 1 };
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    dom->fd = fd[0]; dom->head = dom->tail = 0; dom->disconnected = false;
    write_all(fd[1], &hdr, sizeof(hdr));
    write_all(fd[1], &byte, 1);
    assert(kvmi_wait_event(dom, 1000) == -1);
    struct pollfd p = { .fd = fd[1], .events = POLLIN | POLLHUP };
    assert(poll(&p, 1, 1000) > 0);
    assert(read(fd[1], &byte, 1) == 0);
    close(fd[0]); close(fd[1]);
}

#define CLIENT_THREADS 8
#define REQUESTS_PER_THREAD 100
static void test_partial_event(struct kvmi_dom *dom)
{
    int fd[2];
    struct kvmi_msg_hdr hdr = { .id = KVMI_VM_EVENT, .seq = 11,
                                .size = sizeof(struct kvmi_event_hdr) };
    struct kvmi_event_hdr body = { .event = KVMI_VM_EVENT_UNHOOK };
    struct kvmi_dom_event *ev;

    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    dom->fd = fd[0]; dom->head = dom->tail = 0; dom->disconnected = false;

    /* A partial message must time out without being consumed. */
    write_all(fd[1], &hdr, sizeof(hdr));
    write_all(fd[1], &body, sizeof(body) / 2);
    assert(kvmi_wait_event(dom, 100) == -1 && errno == ETIMEDOUT);

    /* The rest of the payload completes the event. */
    write_all(fd[1], (char *)&body + sizeof(body) / 2,
              sizeof(body) - sizeof(body) / 2);
    assert(!kvmi_wait_event(dom, 1000));
    assert(!kvmi_pop_event(dom, &ev) && ev->seq == 11);
    free(ev);

    close(fd[0]); close(fd[1]);
}

static void *concurrent_peer(void *opaque)
{
    int fd = *(int *)opaque;
    unsigned char payload[128];
    for (unsigned int i = 0; i < CLIENT_THREADS * REQUESTS_PER_THREAD; i++) {
        struct kvmi_msg_hdr req, reply;
        struct kvmi_error_code ec = {0};
        read_all(fd, &req, sizeof(req));
        assert(req.id == KVMI_VM_CHECK_COMMAND && req.size <= sizeof(payload));
        read_all(fd, payload, req.size);
        if (i % 8 == 0) {
            struct kvmi_msg_hdr evhdr = { .id = KVMI_VM_EVENT, .seq = i, .size = sizeof(struct kvmi_event_hdr) };
            struct kvmi_event_hdr event = { .event = KVMI_VM_EVENT_UNHOOK };
            write_all(fd, &evhdr, sizeof(evhdr));
            write_all(fd, &event, sizeof(event));
        }
        reply = (struct kvmi_msg_hdr){ .id = req.id, .seq = req.seq, .size = sizeof(ec) };
        /* Split every header into two writes to exercise stream framing. */
        write_all(fd, &reply, 3);
        write_all(fd, (char *)&reply + 3, sizeof(reply) - 3);
        write_all(fd, &ec, sizeof(ec));
    }
    return NULL;
}

static void *concurrent_client(void *opaque)
{
    struct kvmi_dom *dom = opaque;
    for (unsigned int i = 0; i < REQUESTS_PER_THREAD; i++)
        assert(!kvmi_check_command(dom, KVMI_VM_PAUSE_VCPU));
    return NULL;
}

static void test_concurrent_requests(struct kvmi_dom *dom)
{
    int fd[2];
    pthread_t peer, clients[CLIENT_THREADS];
    struct kvmi_dom_event *event;
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    dom->fd = fd[0]; dom->head = dom->tail = 0; dom->disconnected = false;
    assert(!pthread_create(&peer, NULL, concurrent_peer, &fd[1]));
    for (size_t i = 0; i < CLIENT_THREADS; i++)
        assert(!pthread_create(&clients[i], NULL, concurrent_client, dom));
    for (size_t i = 0; i < CLIENT_THREADS; i++)
        assert(!pthread_join(clients[i], NULL));
    assert(!pthread_join(peer, NULL));
    assert(kvmi_get_pending_events(dom) == CLIENT_THREADS * REQUESTS_PER_THREAD / 8);
    for (unsigned int i = 0; i < CLIENT_THREADS * REQUESTS_PER_THREAD; i += 8) {
        assert(!kvmi_pop_event(dom, &event));
        assert(event->seq == i);
        free(event);
    }
    assert(kvmi_pop_event(dom, &event) == -1 && errno == EAGAIN);
    close(fd[0]); close(fd[1]);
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
    bool consumed;
    assert(recv_any_reply(&dom, &consumed) == 0 && consumed);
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
    struct physical_case tc = { .fd = fd[1], .base = 4090, .size = sizeof(physical) };
    assert(!pthread_create(&peer, NULL, physical_peer, &tc));
    assert(kvmi_read_physical(&dom, tc.base, physical, sizeof(physical)) == 0);
    for (size_t i = 0; i < sizeof(physical); i++)
        assert(physical[i] == 0x5a);
    assert(kvmi_write_physical(&dom, 4090, physical, sizeof(physical)) == 0);
    assert(!pthread_join(peer, NULL));
    assert(kvmi_read_physical(&dom, UINT64_MAX, physical, 2) == -1 && errno == EINVAL);
    assert(kvmi_write_physical(&dom, 0, physical, UINT16_MAX + 1) == -1 && errno == E2BIG);
    close(fd[0]); close(fd[1]);
    test_physical_boundaries(&dom);
    test_partial_read_failure(&dom);
    test_batch_flush(&dom);
    test_batch_error_recovery(&dom);
    test_malformed_batch_disconnect(&dom);
    test_views(&dom);
    test_concurrent_requests(&dom);
    test_malformed_wait_event(&dom);
    test_partial_event(&dom);
    pthread_mutex_destroy(&dom.lock);
    pthread_mutex_destroy(&dom.event_lock);
    return 0;
}
