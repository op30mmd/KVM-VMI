/*
 * Copyright (C) 2017-2023 Bitdefender S.R.L.
 *
 * The KVMI Library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 3 of the License, or (at your option) any later version.
 *
 * The KVMI Library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with the GNU C Library; if not, see
 * <http://www.gnu.org/licenses/>
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <poll.h>
#include <sys/stat.h>
#include <stdarg.h>
#include <linux/kvm_para.h>
#include "linux/kvmmem.h"

#include "libkvmi.h"
#include "kvm_compat.h"
#include "list.h"

#ifndef KVM_EAGAIN
#define KVM_EAGAIN EAGAIN
#endif
#ifndef KVM_ENOENT
#define KVM_ENOENT ENOENT
#endif
#ifndef KVM_ENOMEM
#define KVM_ENOMEM ENOMEM
#endif
#ifndef KVM_EBUSY
#define KVM_EBUSY EBUSY
#endif

#define MIN( X, Y ) ( ( X ) < ( Y ) ? ( X ) : ( Y ) )

/* VSOCK types and consts */
/* #include "kernel/uapi/linux/vm_sockets.h" */
typedef unsigned short __kernel_sa_family_t;
struct sockaddr_vm {
	__kernel_sa_family_t svm_family;
	unsigned short       svm_reserved1;
	unsigned int         svm_port;
	unsigned int         svm_cid;
	unsigned char        svm_zero[sizeof( struct sockaddr ) - sizeof( sa_family_t ) - sizeof( unsigned short ) -
                               sizeof( unsigned int ) - sizeof( unsigned int )];
};
#ifndef AF_VSOCK
#define AF_VSOCK 40 /* vSockets                 */
#define PF_VSOCK AF_VSOCK
#endif

#ifndef VMADDR_CID_ANY
#define VMADDR_CID_ANY -1U
#endif

#define MAX_QUEUED_EVENTS        16384
#define MAX_BATCH_IOVS           ( 50 )
#define MAX_BATCH_BYTES ( 1024 * 1024 )
#define BATCH_PREALLOCATED_PAGES 4
#define MIN_KVMI_VERSION         1
#define MIN_HANDSHAKE_DATA       offsetof( struct kvmi_qemu2introspector, name )
#define MAX_HANDSHAKE_DATA       ( 64 * 1024 )
#define MAX_MAP_RETRIES          30
#define MAP_RETRY_WARNING        3
#define MAP_RETRY_SLEEP_SECS     1

#define KVMI_MAX_TIMEOUT 15000

struct kvmi_dom {
	int                           fd;
	int                           kvmmem_fd; /* /dev/kvmmem, -1 if closed */
	unsigned int                  api_version;
	struct kvmi_features          supported;
	bool                          disconnected;
	void *                        cb_ctx;
	struct kvmi_dom_event *       events;
	struct kvmi_dom_event *       event_last;
	unsigned int                  event_count;
	pthread_mutex_t               event_lock;
	pthread_mutex_t               lock;
	struct kvmi_qemu2introspector hsk;

	char     buff[5 * KVMI_MSG_SIZE];
	unsigned head;
	unsigned tail;
};

struct kvmi_ctx {
	kvmi_new_guest_cb  accept_cb;
	kvmi_handshake_cb  handshake_cb;
	void *             cb_ctx;
	pthread_t          th_id;
	bool               th_started;
	int                th_fds[2];
	int                fd;
	pthread_mutex_t    hs_lock; /* protects hs_fd */
	int                hs_fd;   /* socket of the in-progress handshake, -1 */
	struct sockaddr_un un_addr;
	struct sockaddr_vm v_addr;
};

struct kvmi_batch {
	struct kvmi_dom *dom;
	struct iovec *   vec;
	size_t           vec_allocated;
	size_t           vec_pos;
	struct iovec     static_vec;
	size_t           static_space;
	size_t           filled;
	unsigned int     pending_replies;
};

struct kvmi_set_registers_msg {
	struct kvmi_msg_hdr  hdr;
	struct kvmi_vcpu_hdr vcpu;
	struct kvm_regs      regs;
};

struct kvmi_set_page_access_msg {
	struct kvmi_msg_hdr         hdr;
	struct kvmi_vm_set_page_access cmd;
};

struct kvmi_pause_vcpu_msg {
	struct kvmi_msg_hdr     hdr;
	struct kvmi_vm_pause_vcpu cmd;
};

static long        pagesize;
static short       pageshift;
static size_t      batch_preallocated_size;
static kvmi_log_cb log_cb;
static void *      log_ctx;

static int  recv_reply( struct kvmi_dom *dom, const struct kvmi_msg_hdr *req, void *dest, size_t *dest_size );
static int  __kvmi_get_version( void *dom, unsigned int *version, struct kvmi_features *features );
static int  __kvmi_batch_commit( struct kvmi_batch *grp, bool wait_for_reply );
static bool is_event( unsigned msg_id );
static int kvmi_push_event( struct kvmi_dom *dom, unsigned int seq, unsigned int size, kvmi_timeout_t ms );
static int  convert_kvm_error_to_errno( int err );

bool kvmi_remote_mapping_v2( void )
{
	/* mappings are made through /dev/kvmmem with the v2 file ABI */
	return true;
}

__attribute__( ( constructor ) ) static void lib_init( void )
{
	pagesize                = sysconf( _SC_PAGE_SIZE );
	pageshift               = __builtin_ctzl( pagesize );
	batch_preallocated_size = pagesize * BATCH_PREALLOCATED_PAGES;
}

static void kvmi_log_generic( kvmi_log_level level, const char *s, va_list va )
{
	char *buf = NULL;

	if ( !log_cb )
		return;

	if ( vasprintf( &buf, s, va ) < 0 )
		return;

	log_cb( level, buf, log_ctx );

	free( buf );
}

static void kvmi_log_error( const char *s, ... )
{
	va_list va;

	va_start( va, s );
	kvmi_log_generic( KVMI_LOG_LEVEL_ERROR, s, va );
	va_end( va );
}

static void kvmi_log_warning( const char *s, ... )
{
	va_list va;

	va_start( va, s );
	kvmi_log_generic( KVMI_LOG_LEVEL_WARNING, s, va );
	va_end( va );
}

static bool setup_socket( struct kvmi_ctx *ctx, const struct sockaddr *sa, size_t sa_size, int pf )
{
	ctx->fd = socket( pf, SOCK_STREAM, 0 );

	if ( ctx->fd == -1 )
		return false;

	if ( bind( ctx->fd, sa, sa_size ) == -1 )
		return false;

	if ( listen( ctx->fd, SOMAXCONN ) == -1 )
		return false;

	/* mark the file descriptor as close-on-execute */
	if ( fcntl( ctx->fd, F_SETFD, FD_CLOEXEC ) < 0 )
		return false;

	return true;
}

static bool setup_unix_socket( struct kvmi_ctx *ctx, const char *path )
{
	bool             done;
	struct sockaddr *sa;

	if ( !path || path[0] == 0 )
		return false;

	if ( strlen( path ) >= sizeof( ctx->un_addr.sun_path ) ) {
		errno = ENAMETOOLONG;
		return false;
	}

	/* Address already in use: remove a stale socket, ignoring the race */
	if ( unlink( path ) && errno != ENOENT )
		return false;

	ctx->un_addr.sun_family = AF_UNIX;
	memcpy( ctx->un_addr.sun_path, path, strlen( path ) + 1 );

	sa = ( struct sockaddr * )&ctx->un_addr;

	done = setup_socket( ctx, sa, sizeof( ctx->un_addr ), PF_UNIX );

	if ( done )
		done = !chmod( ctx->un_addr.sun_path, 0700 );

	return done;
}

static bool setup_vsock( struct kvmi_ctx *ctx, unsigned int port )
{
	struct sockaddr *sa;

	if ( !port )
		return false;

	ctx->v_addr.svm_family = AF_VSOCK;
	ctx->v_addr.svm_cid    = VMADDR_CID_ANY;
	ctx->v_addr.svm_port   = port;

	sa = ( struct sockaddr * )&ctx->v_addr;

	return setup_socket( ctx, sa, sizeof( ctx->v_addr ), PF_VSOCK );
}

bool kvmi_domain_is_connected( const void *d )
{
	const struct kvmi_dom *dom = d;

	return !dom->disconnected;
}

int kvmi_memory_mapping( void *d, bool enable )
{
	struct kvmi_dom *dom = d;
	int              err = 0;

	/*
	 * kvmmem_fd is also read by kvmi_map_physical_page() and closed by
	 * kvmi_domain_close(); serialize all of them or a concurrent
	 * enable/disable can double close, leak, or mmap a recycled fd.
	 */
	pthread_mutex_lock( &dom->lock );

	if ( enable ) {
		struct kvmmem_set_vm req;
		int                   fd;

		if ( dom->kvmmem_fd >= 0 )
			goto out;

		fd = open( "/dev/kvmmem", O_RDWR | O_CLOEXEC );
		if ( fd < 0 ) {
			err = -1;
			goto out;
		}

		memset( &req, 0, sizeof( req ) );
		memcpy( req.uuid, dom->hsk.uuid, sizeof( req.uuid ) );

		if ( ioctl( fd, KVMMEM_IOCTL_SET_VM, &req ) ) {
			int saved = errno;

			close( fd );
			errno = saved;
			err = -1;
			goto out;
		}
		dom->kvmmem_fd = fd;
	} else {
		int fd = dom->kvmmem_fd;

		dom->kvmmem_fd = -1;
		if ( fd >= 0 )
			close( fd );
	}

out:
	pthread_mutex_unlock( &dom->lock );
	return err;
}

static void check_if_disconnected( struct kvmi_dom *dom, int err, kvmi_timeout_t ms, bool can_timeout )
{
	if ( dom->disconnected || !err )
		return;

	if ( err == ETIMEDOUT && ( can_timeout || ms == KVMI_NOWAIT ) )
		return;

	dom->disconnected = true;
}

static int do_wait( struct kvmi_dom *dom, bool write, kvmi_timeout_t ms, bool can_timeout )
{
	short         event = write ? POLLOUT : POLLIN;
	int           err;
	struct pollfd pfd[1] = {};

	pfd[0].fd     = dom->fd;
	pfd[0].events = event;

	do {
		err = poll( pfd, 1, ms );
	} while ( err < 0 && errno == EINTR );

	if ( !err ) {
		/*
		 * The man page does not specify if poll() sets errno to
		 * ETIMEDOUT before returning 0
		 */
		errno = ETIMEDOUT;
		goto out_err;
	}

	if ( err < 0 )
		goto out_err;

	/* a hangup with pending data still has to be read first */
	if ( ( pfd[0].revents & POLLHUP ) && !( pfd[0].revents & event ) ) {
		errno = EPIPE;
		goto out_err;
	}

	return 0;

out_err:
	check_if_disconnected( dom, errno, ms, can_timeout );
	return -1;
}

static ssize_t buff_read( struct kvmi_dom *dom, kvmi_timeout_t ms )
{
	ssize_t ret;

wait:
	if ( do_wait( dom, false, ms, false ) < 0 )
		return -1;

	do {
		ret = recv( dom->fd, dom->buff + dom->tail, sizeof( dom->buff ) - dom->tail, 0 );
	} while ( ret < 0 && errno == EINTR );

	if ( !ret ) {
		errno             = ENOTCONN;
		dom->disconnected = true;
		return -1;
	}

	if ( ret < 0 ) {
		if ( errno == EAGAIN || errno == EWOULDBLOCK )
			/* go wait for the socket to become available again */
			goto wait;
		check_if_disconnected( dom, errno, ms, false );
		return -1;
	}

	return ret;
}

static int __do_read( struct kvmi_dom *dom, void *buf, size_t size, kvmi_timeout_t ms )
{
	char *dest = buf;

	errno = 0;

	while ( size ) {
		size_t  cached = dom->tail - dom->head;
		ssize_t n;

		if ( cached ) {
			size_t bytes = MIN( size, cached );

			memcpy( dest, dom->buff + dom->head, bytes );

			if ( bytes == cached )
				dom->head = dom->tail = 0;
			else
				dom->head += bytes;

			dest += bytes;
			size -= bytes;

			if ( !size )
				break;
		}

		n = buff_read( dom, ms );

		if ( n < 0 )
			return -1;

		dom->tail += n;
	}

	return 0;
}

static int do_read( struct kvmi_dom *dom, void *buf, size_t size )
{
	return __do_read( dom, buf, size, KVMI_MAX_TIMEOUT );
}

static long long now_ms( void )
{
	struct timespec ts;

	clock_gettime( CLOCK_MONOTONIC, &ts );

	return ( long long )ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/*
 * Read with an overall deadline instead of a per-recv timeout: a peer
 * that keeps trickling bytes cannot extend the wait indefinitely.
 */
static int do_read_deadline( struct kvmi_dom *dom, void *buf, size_t size,
                             long long deadline )
{
	long long       remaining = deadline - now_ms();
	kvmi_timeout_t ms;

	if ( remaining <= 0 ) {
		errno = ETIMEDOUT;
		return -1;
	}

	ms = remaining > KVMI_MAX_TIMEOUT ? KVMI_MAX_TIMEOUT : ( kvmi_timeout_t )remaining;

	return __do_read( dom, buf, size, ms );
}

static ssize_t do_write_iov( struct kvmi_dom *dom, struct iovec *iov, size_t iov_len )
{
	struct msghdr msg = { .msg_iov = iov, .msg_iovlen = iov_len };

	errno = 0;

	for ( ;; ) {
		ssize_t n;

		if ( do_wait( dom, true, KVMI_MAX_TIMEOUT, false ) < 0 )
			return -1;

		do {
			n = sendmsg( dom->fd, &msg, MSG_NOSIGNAL );
		} while ( n < 0 && errno == EINTR );

		if ( n >= 0 )
			return n;

		if ( errno != EAGAIN && errno != EWOULDBLOCK ) {
			check_if_disconnected( dom, errno, KVMI_MAX_TIMEOUT, false );
			return -1;
		}
	}

	return 0;
}

static int do_write( struct kvmi_dom *dom, struct iovec *iov, size_t iov_len, size_t to_send )
{
	size_t      iov_idx = 0, prev = 0;

	while ( to_send ) {
		ssize_t n;

		if ( !prev )
			n = do_write_iov( dom, iov + iov_idx, iov_len - iov_idx );
		else {
			struct iovec tmp;

			tmp.iov_base = iov[iov_idx].iov_base + prev;
			tmp.iov_len  = iov[iov_idx].iov_len - prev;

			n = do_write_iov( dom, &tmp, 1 );
		}

		if ( n <= 0 || ( size_t )n > to_send )
			return -1;

		if ( ( size_t )n == to_send )
			return 0;


		to_send -= n;

		while ( n ) {
			if ( prev + n >= iov[iov_idx].iov_len ) {
				n -= iov[iov_idx].iov_len - prev;
				iov_idx++;

				prev = 0;
			} else {
				prev += n;
				break;
			}
		}
	}

	return 0;
}

static int consume_bytes( struct kvmi_dom *dom, size_t size )
{
	while ( size ) {
		unsigned char buf[1024];
		size_t        chunk = ( size < sizeof( buf ) ) ? size : sizeof( buf );

		if ( do_read( dom, buf, chunk ) )
			return -1;

		size -= chunk;
	}

	return 0;
}

static bool unsupported_version( struct kvmi_dom *dom )
{
	unsigned int         version;
	struct kvmi_features supported;

	if ( __kvmi_get_version( dom, &version, &supported ) ) {
		kvmi_log_error( "failed to retrieve the protocol version (invalid authentication token?)" );
		return true;
	}

	if ( version < MIN_KVMI_VERSION ) {
		kvmi_log_error( "invalid protocol version (received 0x%08x, expected at least 0x%08x)", version,
		                MIN_KVMI_VERSION );
		return true;
	}

	dom->api_version = version;
	dom->supported   = supported;

	return false;
}

static int consume_bytes_deadline( struct kvmi_dom *dom, size_t size,
                                   long long deadline )
{
	char buff[256];

	while ( size ) {
		size_t chunk = MIN( size, sizeof( buff ) );

		if ( do_read_deadline( dom, buff, chunk, deadline ) )
			return -1;
		size -= chunk;
	}

	return 0;
}

static int read_qemu_data( struct kvmi_dom *dom, struct kvmi_qemu2introspector *qemu )
{
	long long deadline = now_ms() + KVMI_MAX_TIMEOUT;
	size_t incoming, useful;
	void * ptr;

	memset( qemu, 0, sizeof( *qemu ) );

	if ( do_read_deadline( dom, &qemu->struct_size, sizeof( qemu->struct_size ), deadline ) )
		return -1;

	incoming = qemu->struct_size;

	if ( incoming < MIN_HANDSHAKE_DATA ) {
		errno = ENODATA;
		return -1;
	}

	if ( incoming > MAX_HANDSHAKE_DATA ) {
		errno = E2BIG;
		return -1;
	}

	qemu->struct_size = MIN( incoming, sizeof( *qemu ) );
	ptr               = ( char * )qemu + sizeof( qemu->struct_size );
	useful            = qemu->struct_size - sizeof( qemu->struct_size );

	if ( do_read_deadline( dom, ptr, useful, deadline ) )
		return -1;

	qemu->name[sizeof( qemu->name ) - 1] = 0;

	incoming -= sizeof( qemu->struct_size );
	incoming -= useful;

	return consume_bytes_deadline( dom, incoming, deadline );
}

static bool handshake_done( struct kvmi_ctx *ctx, struct kvmi_dom *dom )
{
	struct kvmi_qemu2introspector *qemu  = &dom->hsk;
	struct kvmi_introspector2qemu  intro;
	struct iovec                   iov   = { .iov_base = &intro, .iov_len = sizeof( intro ) };

	if ( read_qemu_data( dom, qemu ) ) {
		kvmi_log_error( "Invalid handshake data" );
		return false;
	}

	memset( &intro, 0, sizeof( intro ) );
	intro.struct_size = sizeof( intro );
	if ( ctx->handshake_cb && ctx->handshake_cb( qemu, &intro, ctx->cb_ctx ) < 0 )
		return false;

	/*
	 * The callback may shrink the structure to hide unsupported fields.
	 * Never write more than it asked for (QEMU reads exactly that much),
	 * and never less than the size field itself.
	 */
	if ( intro.struct_size < sizeof( intro.struct_size ) || intro.struct_size > sizeof( intro ) ) {
		errno = EINVAL;
		return false;
	}

	iov.iov_len = intro.struct_size;
	return do_write( dom, &iov, 1, iov.iov_len ) == 0;
}

/* The same sequence variable is used by all domains. */
static unsigned int new_seq( void )
{
	static unsigned int seq;

	return __sync_add_and_fetch( &seq, 1 );
}

static void kvmi_batch_init( struct kvmi_batch *grp, struct kvmi_dom *dom )
{
	grp->dom                 = dom;
	grp->static_vec.iov_base = grp + 1;
	grp->static_space        = batch_preallocated_size - sizeof( *grp );
}

void *kvmi_batch_alloc( void *dom )
{
	struct kvmi_batch *grp;

	grp = calloc( 1, batch_preallocated_size );
	if ( grp )
		kvmi_batch_init( grp, dom );

	return grp;
}

static void kvmi_batch_free_iov( struct kvmi_batch *grp )
{
	struct iovec *iov = grp->vec;
	size_t        n   = grp->vec_allocated;

	if ( iov ) {
		for ( ; n--; iov++ )
			if ( iov->iov_base != grp->static_vec.iov_base )
				free( iov->iov_base );

		free( grp->vec );
		grp->vec           = NULL;
		grp->vec_allocated = 0;
		grp->vec_pos       = 0;
	}
}

void kvmi_batch_free( void *_grp )
{
	struct kvmi_batch *grp = _grp;

	if ( !grp )
		return;

	kvmi_batch_free_iov( grp );

	free( grp );
}

static void kvmi_batch_reset( struct kvmi_batch *grp )
{
	struct kvmi_dom *dom = grp->dom;

	kvmi_batch_free_iov( grp );

	memset( grp, 0, batch_preallocated_size );
	kvmi_batch_init( grp, dom );
}

static int kvmi_enlarge_batch_iovec( struct kvmi_batch *grp )
{
	size_t        old_size = grp->vec_allocated;
	size_t        new_size = ( old_size + 1 ) * 2;
	struct iovec *new_ptr;

	new_ptr = realloc( grp->vec, new_size * sizeof( *grp->vec ) );
	if ( !new_ptr )
		return -1;

	grp->vec = new_ptr;
	memset( grp->vec + old_size, 0, ( new_size - old_size ) * sizeof( *grp->vec ) );
	grp->vec_allocated = new_size;

	return 0;
}

static bool message_added_to_static_buffer( struct kvmi_batch *grp, const void *src, size_t src_size )
{
	size_t dest_space;
	char * dest;

	if ( grp->vec )
		return false;

	dest       = ( char * )grp->static_vec.iov_base + grp->static_vec.iov_len;
	dest_space = grp->static_space - grp->static_vec.iov_len;

	if ( src_size > dest_space )
		return false;

	memcpy( dest, src, src_size );

	grp->static_vec.iov_len += src_size;

	return true;
}

static int __kvmi_batch_add( struct kvmi_batch *grp, const void *data, size_t data_size )
{
	struct iovec *iov;

	if ( message_added_to_static_buffer( grp, data, data_size ) )
		goto out;

	if ( grp->vec_pos == grp->vec_allocated ) {
		if ( kvmi_enlarge_batch_iovec( grp ) )
			return -1;

		if ( grp->vec_pos == 0 ) {
			grp->vec[0].iov_base = grp->static_vec.iov_base;
			grp->vec[0].iov_len  = grp->static_vec.iov_len;
			grp->vec_pos         = 1;
		}
	}

	iov = grp->vec + grp->vec_pos;

	iov->iov_base = malloc( data_size );
	if ( !iov->iov_base )
		return -1;

	memcpy( iov->iov_base, data, data_size );
	iov->iov_len = data_size;

	grp->vec_pos++;

out:
	grp->filled += data_size;
	return 0;
}

static int kvmi_batch_check_space( struct kvmi_batch *grp, size_t data_size, size_t count )
{
	if ( data_size > MAX_BATCH_BYTES || grp->filled + data_size > MAX_BATCH_BYTES )
		return -1;

	if ( grp->vec_pos + count >= MAX_BATCH_IOVS )
		return -1;

	return 0;
}

static int kvmi_batch_add( struct kvmi_batch *grp, const void *data, size_t data_size,
                           bool expects_reply )
{
	if ( !data_size )
		return 0;

	if ( kvmi_batch_check_space( grp, data_size, 1 ) ) {
		int err = __kvmi_batch_commit( grp, true );
		int saved_errno = errno;
		kvmi_batch_reset( grp );
		if ( err ) {
			errno = saved_errno;
			return -1;
		}
	}

	if ( __kvmi_batch_add( grp, data, data_size ) )
		return -1;

	if ( expects_reply )
		grp->pending_replies++;

	return 0;
}

static int recv_any_reply( struct kvmi_dom *dom, bool *consumed )
{
	struct kvmi_msg_hdr    hdr;
	struct kvmi_error_code ec;
	int err;

	*consumed = false;
	for ( ;; ) {
		err = do_read( dom, &hdr, sizeof( hdr ) );
		if ( err )
			return err;
		if ( !is_event( hdr.id ) )
			break;
		if ( kvmi_push_event( dom, hdr.seq, hdr.size, KVMI_WAIT ) ) {
			shutdown( dom->fd, SHUT_RDWR );
			return -1;
		}
	}

	if ( hdr.size < sizeof( ec ) ) {
		errno = EINVAL;
		return -1;
	}

	err = do_read( dom, &ec, sizeof( ec ) );
	if ( err )
		return err;

	if ( hdr.size > sizeof( ec ) && consume_bytes( dom, hdr.size - sizeof( ec ) ) )
		return -1;

	*consumed = true;
	if ( ec.err ) {
		errno = convert_kvm_error_to_errno( ec.err );
		return -1;
	}

	return 0;
}

static int __kvmi_batch_commit( struct kvmi_batch *grp, bool wait_for_reply )
{
	struct kvmi_dom *dom = grp->dom;
	struct iovec *   iov;
	size_t           n;
	int              err = 0;

	if ( grp->vec_pos ) {
		n   = grp->vec_pos;
		iov = grp->vec;
	} else if ( grp->static_vec.iov_len ) {
		n   = 1;
		iov = &grp->static_vec;
	} else {
		return 0;
	}

	pthread_mutex_lock( &dom->lock );

	err = do_write( dom, iov, n, grp->filled );
	if ( err ) {
		/* A partially written batch cannot safely be retried. */
		shutdown( dom->fd, SHUT_RDWR );
	} else {
		int first_error = 0;

		while ( wait_for_reply && grp->pending_replies ) {
			bool consumed;
			int rc = recv_any_reply( dom, &consumed );

			if ( rc && !first_error )
				first_error = errno;
			if ( !consumed ) {
				/* Framing is unknown; don't leave a poisoned stream usable. */
				shutdown( dom->fd, SHUT_RDWR );
				break;
			}
			grp->pending_replies--;
		}
		if ( first_error ) {
			err = -1;
			errno = first_error;
		}
	}

	pthread_mutex_unlock( &dom->lock );

	return err;
}

int kvmi_batch_commit( void *_grp )
{
	struct kvmi_batch *grp = _grp;
	int                err;

	err = __kvmi_batch_commit( grp, true );
	int saved_errno = errno;
	/* Sent batches must never be replayed, including on command errors. */
	kvmi_batch_reset( grp );
	errno = saved_errno;
	return err;
}

static int set_nonblock( int fd )
{
	int flags = fcntl( fd, F_GETFL );

	if ( flags == -1 )
		return -1;

	if ( fcntl( fd, F_SETFL, flags | O_NONBLOCK ) == -1 )
		return -1;

	return 0;
}

static void *accept_worker( void *_ctx )
{
	struct kvmi_ctx *ctx = _ctx;

	for ( ;; ) {
		struct kvmi_dom *dom;
		int              ret;
		int              fd;
		struct pollfd    fds[2];

		memset( fds, 0, sizeof( fds ) );

		fds[0].fd     = ctx->fd;
		fds[0].events = POLLIN;

		fds[1].fd     = ctx->th_fds[0];
		fds[1].events = POLLIN;

		do {
			ret = poll( fds, sizeof( fds ) / sizeof( fds[0] ), -1 );
		} while ( ret < 0 && errno == EINTR );

		if ( ret < 0 )
			break;

		if ( fds[1].revents )
			break;

		if ( !fds[0].revents )
			break;

		do {
			fd = accept( ctx->fd, NULL, NULL );
		} while ( fd < 0 && errno == EINTR );

		if ( fd == -1 ) {
			if ( errno == ECONNABORTED || errno == EAGAIN || errno == EWOULDBLOCK )
				continue;
			if ( errno == EMFILE || errno == ENFILE || errno == ENOMEM || errno == ENOBUFS ) {
				/* Back off, but remain responsive to shutdown. */
				ret = poll( &fds[1], 1, 100 );
				if ( ret > 0 || ( ret < 0 && errno != EINTR ) )
					break;
				continue;
			}
			break;
		}

		if ( set_nonblock( fd ) ) {
			shutdown( fd, SHUT_RDWR );
			close( fd );
			continue;
		}

		pthread_mutex_lock( &ctx->hs_lock );
		ctx->hs_fd = fd;
		pthread_mutex_unlock( &ctx->hs_lock );

		dom = calloc( 1, sizeof( *dom ) );
		if ( !dom ) {
			close( fd );
			continue;
		}

		dom->fd = fd;
		dom->kvmmem_fd = -1;
		pthread_mutex_init( &dom->event_lock, NULL );
		pthread_mutex_init( &dom->lock, NULL );

		ret = handshake_done( ctx, dom );

		pthread_mutex_lock( &ctx->hs_lock );
		ctx->hs_fd = -1;
		pthread_mutex_unlock( &ctx->hs_lock );

		if ( !ret ) {
			kvmi_log_error( "the handshake has failed" );
			kvmi_domain_close( dom, true );
			continue;
		}

		if ( unsupported_version( dom ) ) {
			kvmi_domain_close( dom, true );
			continue;
		}

		dom->cb_ctx = ctx->cb_ctx;

		if ( ctx->accept_cb( dom, &dom->hsk.uuid, ctx->cb_ctx ) != 0 ) {
			kvmi_domain_close( dom, true );
			continue;
		}
	}

	return NULL;
}

static struct kvmi_ctx *alloc_kvmi_ctx( kvmi_new_guest_cb accept_cb, kvmi_handshake_cb hsk_cb, void *cb_ctx )
{
	struct kvmi_ctx *ctx;

	if ( !accept_cb )
		return NULL;

	ctx = calloc( 1, sizeof( *ctx ) );
	if ( !ctx )
		return NULL;

	ctx->fd    = -1;
	ctx->hs_fd = -1;

	pthread_mutex_init( &ctx->hs_lock, NULL );

	ctx->accept_cb    = accept_cb;
	ctx->handshake_cb = hsk_cb;
	ctx->cb_ctx       = cb_ctx;

	ctx->th_fds[0] = -1;
	ctx->th_fds[1] = -1;

	/* these will be used to signal the accept worker to exit */
	if ( pipe( ctx->th_fds ) < 0 ) {
		free( ctx );
		return NULL;
	}

	return ctx;
}

static bool start_listener( struct kvmi_ctx *ctx )
{
	if ( pthread_create( &ctx->th_id, NULL, accept_worker, ctx ) )
		return false;

	ctx->th_started = true;
	return true;
}

void *kvmi_init_unix_socket( const char *socket, kvmi_new_guest_cb accept_cb, kvmi_handshake_cb hsk_cb, void *cb_ctx )
{
	struct kvmi_ctx *ctx;
	int              err;

	errno = 0;

	ctx = alloc_kvmi_ctx( accept_cb, hsk_cb, cb_ctx );
	if ( !ctx )
		return NULL;

	if ( !setup_unix_socket( ctx, socket ) )
		goto out_err;

	if ( !start_listener( ctx ) )
		goto out_err;

	return ctx;
out_err:
	err = errno;
	kvmi_uninit( ctx );
	errno = err;
	return NULL;
}

void *kvmi_init_vsock( unsigned int port, kvmi_new_guest_cb accept_cb, kvmi_handshake_cb hsk_cb, void *cb_ctx )
{
	struct kvmi_ctx *ctx;
	int              err;

	errno = 0;

	ctx = alloc_kvmi_ctx( accept_cb, hsk_cb, cb_ctx );
	if ( !ctx )
		return NULL;

	if ( !setup_vsock( ctx, port ) )
		goto out_err;

	if ( !start_listener( ctx ) )
		goto out_err;

	return ctx;
out_err:
	err = errno;
	kvmi_uninit( ctx );
	errno = err;
	return NULL;
}

void kvmi_uninit( void *_ctx )
{
	struct kvmi_ctx *ctx = _ctx;

	if ( !ctx )
		return;

	if ( ctx->fd != -1 ) {
		shutdown( ctx->fd, SHUT_RDWR );
		close( ctx->fd );
	}

	/*
	 * The accept thread may be in the middle of a blocking handshake:
	 * shut its socket down so that it exits instead of making the join
	 * below wait for the handshake timeout.
	 */
	pthread_mutex_lock( &ctx->hs_lock );
	if ( ctx->hs_fd >= 0 )
		shutdown( ctx->hs_fd, SHUT_RDWR );
	pthread_mutex_unlock( &ctx->hs_lock );

	if ( ctx->th_fds[1] != -1 && ctx->th_started ) {
		ssize_t n;

		/* we have a running thread */
		do {
			n = write( ctx->th_fds[1], "\n", 1 );
		} while ( n < 0 && errno == EINTR );

		if ( n != 1 ) {
			/*
			 * The thread could not be woken through the pipe: close
			 * the write end so that its poll() returns POLLHUP and
			 * it exits, then join it before freeing the context.
			 */
			close( ctx->th_fds[1] );
			ctx->th_fds[1] = -1;
		}
		pthread_join( ctx->th_id, NULL );
	}

	/* close pipe between threads */
	if ( ctx->th_fds[0] != -1 )
		close( ctx->th_fds[0] );
	if ( ctx->th_fds[1] != -1 )
		close( ctx->th_fds[1] );

	pthread_mutex_destroy( &ctx->hs_lock );

	free( ctx );
}

/*
 * This function is called by the child of a process that did kvm_init().
 * All this does is close the file descriptor so that there's no longer
 * a reference to it. The threads cannot be uninitialized because after
 * fork they are in an undefined state (it's unspecified if they can be
 * joined).
 */
void kvmi_close( void *_ctx )
{
	struct kvmi_ctx *ctx = _ctx;

	if ( !ctx )
		return;

	if ( ctx->fd != -1 ) {
		close( ctx->fd );
		ctx->fd = -1;
	}
}

void kvmi_domain_close( void *d, bool do_shutdown )
{
	struct kvmi_dom *dom = d;
	struct kvmi_dom_event *ev;

	if ( !dom )
		return;

	if ( do_shutdown )
		shutdown( dom->fd, SHUT_RDWR );
	close( dom->fd );

	pthread_mutex_lock( &dom->lock );
	if ( dom->kvmmem_fd >= 0 ) {
		close( dom->kvmmem_fd );
		dom->kvmmem_fd = -1;
	}
	pthread_mutex_unlock( &dom->lock );

	for ( ev = dom->events; ev; ) {
		struct kvmi_dom_event *next = ev->next;

		free( ev );
		ev = next;
	}

	pthread_mutex_destroy( &dom->event_lock );
	pthread_mutex_destroy( &dom->lock );

	free( dom );
}

int kvmi_connection_fd( const void *d )
{
	const struct kvmi_dom *dom = d;

	return dom->fd;
}

void kvmi_domain_name( const void *d, char *buffer, size_t buffer_size )
{
	const struct kvmi_dom *dom = d;

	snprintf( buffer, buffer_size, "%s", dom->hsk.name );
}

int64_t kvmi_get_starttime( const void *d )
{
	const struct kvmi_dom *dom = d;

	return dom->hsk.start_time;
}

static int kvmi_send_msg( struct kvmi_dom *dom, unsigned short msg_id, unsigned msg_seq, const void *data,
                          size_t data_size )
{
	struct kvmi_msg_hdr hdr;

	if ( data_size > KVMI_MSG_SIZE ) {
		errno = E2BIG;
		return -1;
	}

	hdr.id   = msg_id;
	hdr.seq  = msg_seq;
	hdr.size = data_size;
	struct iovec        iov[] = {
                { .iov_base = &hdr, .iov_len = sizeof( hdr ) },
                { .iov_base = ( void * )data, .iov_len = data_size },
	};
	size_t n = data_size ? 2 : 1;

	return do_write( dom, iov, n, sizeof( hdr ) + data_size );
}

static bool is_event( unsigned msg_id )
{
	return ( msg_id == KVMI_VCPU_EVENT || msg_id == KVMI_VM_EVENT );
}

static size_t event_specific_size( __u16 event_id )
{
	switch ( event_id ) {
	case KVMI_VCPU_EVENT_BREAKPOINT:
		return sizeof( struct kvmi_vcpu_event_breakpoint );
	case KVMI_VCPU_EVENT_CR:
		return sizeof( struct kvmi_vcpu_event_cr );
	case KVMI_VCPU_EVENT_DESCRIPTOR:
		return sizeof( struct kvmi_vcpu_event_descriptor );
	case KVMI_VCPU_EVENT_MSR:
		return sizeof( struct kvmi_vcpu_event_msr );
	case KVMI_VCPU_EVENT_PF:
		return sizeof( struct kvmi_vcpu_event_pf );
	case KVMI_VCPU_EVENT_TRAP:
		return sizeof( struct kvmi_vcpu_event_trap );
	case KVMI_VCPU_EVENT_SINGLESTEP:
		return sizeof( struct kvmi_vcpu_event_singlestep );
	case KVMI_VCPU_EVENT_XSETBV:
		return sizeof( struct kvmi_vcpu_event_xsetbv );
	default:
		return 0;
	}
}

/*
 * received: [ kvmi_event_hdr ] [ kvmi_vcpu_event ] [ specific ]
 * internal: [ common                       ] [ specific ]
 */
static int copy_event_common_data( struct kvmi_dom_event *ev, size_t *incoming )
{
	const struct kvmi_event_hdr *ev_hdr = ( const void * )ev->buf;
	struct kvmi_event_common *   out     = &ev->event.common;
	struct kvmi_vcpu_event       in;
	size_t                       len     = *incoming;
	size_t                       useful;

	if ( len < sizeof( *ev_hdr ) )
		return -1;

	len -= sizeof( *ev_hdr );

	memset( out, 0, sizeof( *out ) );
	out->event = ev_hdr->event;

	/* VM events (UNHOOK) carry no vCPU data */
	if ( !( ev_hdr->event & 1 ) ) {
		*incoming = len;
		return 0;
	}

	if ( len < sizeof( in ) )
		return -1;

	memset( &in, 0, sizeof( in ) );
	useful = MIN( len, sizeof( in ) );
	memcpy( &in, ev->buf + sizeof( *ev_hdr ), useful );

	if ( in.size < sizeof( in ) || in.size > len )
		return -1;

	out->vcpu = in.vcpu;
	memcpy( &out->arch, &in.arch, sizeof( out->arch ) );

	*incoming = len - in.size;
	return 0;
}

static int copy_event_specific_data( struct kvmi_dom_event *ev, size_t incoming )
{
	const struct kvmi_event_hdr * ev_hdr   = ( const void * )ev->buf;
	const struct kvmi_vcpu_event *in_common;
	size_t                        expected;
	size_t                        useful;

	/* VM events have no vCPU specific data */
	if ( !( ev_hdr->event & 1 ) )
		return 0;

	in_common = ( const void * )( ev->buf + sizeof( *ev_hdr ) );
	expected  = event_specific_size( ev_hdr->event );
	useful    = MIN( expected, incoming );

	if ( useful )
		memcpy( &ev->event.cr, ( const char * )in_common + in_common->size, useful );

	return 0;
}

static int kvmi_read_event_data( struct kvmi_dom *dom, struct kvmi_dom_event *ev, size_t msg_size, kvmi_timeout_t ms )
{
	size_t max_msg_size = sizeof( ev->buf );

	if ( msg_size > max_msg_size )
		goto out_inval;

	if ( __do_read( dom, &ev->buf, msg_size, ms ) )
		return -1;

	if ( copy_event_common_data( ev, &msg_size ) )
		goto out_inval;

	if ( copy_event_specific_data( ev, msg_size ) )
		goto out_inval;

	return 0;

out_inval:
	errno = EINVAL;
	return -1;
}

static int kvmi_push_event( struct kvmi_dom *dom, unsigned int seq, unsigned int size, kvmi_timeout_t ms )
{
	bool                   queued = true;
	struct kvmi_dom_event *new_event;

	new_event = calloc( 1, sizeof( *new_event ) );
	if ( !new_event )
		return -1;

	if ( kvmi_read_event_data( dom, new_event, size, ms ) ) {
		int _errno = errno;

		free( new_event );
		errno = _errno;
		return -1;
	}

	new_event->seq  = seq;
	new_event->next = NULL;

	pthread_mutex_lock( &dom->event_lock );
	/* Don't queue events ad infinitum */
	if ( dom->event_count < MAX_QUEUED_EVENTS ) {
		if ( dom->event_last )
			dom->event_last->next = new_event;
		else
			dom->events = new_event;
		dom->event_last = new_event;
		dom->event_count++;
	} else
		queued = false;
	pthread_mutex_unlock( &dom->event_lock );

	if ( !queued ) {
		free( new_event );
		errno = ENOMEM;
		return -1;
	}

	return 0;
}

/* The caller is responsible for free()-ing the event */
int kvmi_pop_event( void *d, struct kvmi_dom_event **event )
{
	struct kvmi_dom *dom = d;

	pthread_mutex_lock( &dom->event_lock );
	*event = dom->events;
	if ( *event ) {
		dom->events = ( *event )->next;

		if ( --dom->event_count == 0 )
			dom->event_last = NULL;

		( *event )->next = NULL;
	}
	pthread_mutex_unlock( &dom->event_lock );

	if ( *event == NULL ) {
		errno = EAGAIN;
		return -1;
	}

	return 0;
}

size_t kvmi_get_pending_events( void *d )
{
	struct kvmi_dom *dom = d;
	size_t           cnt;

	pthread_mutex_lock( &dom->event_lock );
	cnt = dom->event_count;
	pthread_mutex_unlock( &dom->event_lock );

	return cnt;
}

static int recv_reply_header( struct kvmi_dom *dom, const struct kvmi_msg_hdr *req, size_t *size )
{
	struct kvmi_msg_hdr h;

	while ( !do_read( dom, &h, sizeof( h ) ) ) {
		if ( is_event( h.id ) ) {
			if ( kvmi_push_event( dom, h.seq, h.size, KVMI_WAIT ) ) {
				/* The payload may have been partially or fully read. */
				shutdown( dom->fd, SHUT_RDWR );
				break;
			}
		} else if ( h.id != req->id || h.seq != req->seq ) {
			errno = ENOMSG;
			kvmi_log_error( "Wrong message %u instead of %u (seq %u/%u)", h.id, req->id, h.seq, req->seq );
			/*
			 * Only the header was consumed: drop the stale payload
			 * or the next request would parse it as a header.
			 */
			if ( h.size > KVMI_MSG_SIZE || consume_bytes( dom, h.size ) ) {
				shutdown( dom->fd, SHUT_RDWR );
			}
			break;
		} else {
			*size = h.size;
			return 0;
		}
	}

	return -1;
}

static int convert_kvm_error_to_errno( int err )
{
	switch ( err ) {
		case -KVM_ENOSYS:
			return ENOSYS;
		case -KVM_EFAULT:
			return EFAULT;
		case -KVM_E2BIG:
			return E2BIG;
		case -KVM_EPERM:
			return EPERM;
		case -KVM_EOPNOTSUPP:
			return EOPNOTSUPP;
		case -KVM_EAGAIN:
			return EAGAIN;
		case -KVM_EBUSY:
			return EBUSY;
		case -KVM_EINVAL:
			return EINVAL;
		case -KVM_ENOENT:
			return ENOENT;
		case -KVM_ENOMEM:
			return ENOMEM;
		default:
			return EPROTO;
	}
}

static int recv_error_code( struct kvmi_dom *dom, size_t *msg_size )
{
	struct kvmi_error_code ec;
	int saved_errno;

	if ( *msg_size < sizeof( ec ) ) {
		errno = ENODATA;
		/*
		 * Only the header was consumed: drop the truncated payload so
		 * that the stream stays in sync for the next message.
		 */
		if ( *msg_size && consume_bytes( dom, *msg_size ) )
			dom->disconnected = true;
		return -1;
	}

	if ( do_read( dom, &ec, sizeof( ec ) ) )
		return -1;

	if ( ec.err ) {
		size_t remaining = *msg_size - sizeof( ec );

		saved_errno = convert_kvm_error_to_errno( ec.err );
		if ( remaining && consume_bytes( dom, remaining ) ) {
			/* the stream is out of sync: stop using this domain */
			dom->disconnected = true;
			return -1;
		}
		errno = saved_errno;
		return -1;
	}

	*msg_size -= sizeof( ec );
	return 0;
}

static int recv_reply_data( struct kvmi_dom *dom, size_t incoming, void *dest, size_t *dest_size )
{
	size_t expected = dest_size ? *dest_size : 0;
	size_t useful   = MIN( incoming, expected );

	if ( useful && do_read( dom, dest, useful ) )
		return -1;

	if ( incoming > useful )
		return consume_bytes( dom, incoming - useful );

	if ( expected > useful ) {
		size_t missing = expected - useful;

		memset( ( char * )dest + useful, 0, missing );

		*dest_size = useful;
	}

	return 0;
}

static int recv_reply( struct kvmi_dom *dom, const struct kvmi_msg_hdr *req, void *dest, size_t *dest_size )
{
	size_t incoming;

	if ( recv_reply_header( dom, req, &incoming ) )
		return -1;

	if ( recv_error_code( dom, &incoming ) )
		return -1;

	return recv_reply_data( dom, incoming, dest, dest_size );
}

static int request_raw( struct kvmi_dom *dom, const void *src, size_t src_size, void *dest, size_t *dest_size )
{
	struct iovec               iov = { .iov_base = ( void * )src, .iov_len = src_size };
	const struct kvmi_msg_hdr *req = src;
	int                        err;

	pthread_mutex_lock( &dom->lock );

	err = do_write( dom, &iov, 1, src_size );
	if ( !err )
		err = recv_reply( dom, req, dest, dest_size );

	pthread_mutex_unlock( &dom->lock );

	return err;
}

static int request_iov( struct kvmi_dom *dom, struct iovec *iov, size_t n, size_t size, void *dest, size_t *dest_size )
{
	const struct kvmi_msg_hdr *req = iov[0].iov_base;
	int                        err;

	pthread_mutex_lock( &dom->lock );

	err = do_write( dom, iov, n, size );
	if ( !err )
		err = recv_reply( dom, req, dest, dest_size );

	pthread_mutex_unlock( &dom->lock );

	return err;
}

static int request( struct kvmi_dom *dom, unsigned short msg_id, const void *src, size_t src_size, void *dest,
                    size_t *dest_size )
{
	int                 err;
	struct kvmi_msg_hdr req = { .id = msg_id, .seq = new_seq() };

	pthread_mutex_lock( &dom->lock );

	err = kvmi_send_msg( dom, msg_id, req.seq, src, src_size );

	if ( !err )
		err = recv_reply( dom, &req, dest, dest_size );

	pthread_mutex_unlock( &dom->lock );

	return err;
}

int kvmi_control_events( void *dom, unsigned short vcpu, int id, bool enable )
{
	struct {
		struct kvmi_vcpu_hdr             vcpu;
		struct kvmi_vcpu_control_events cmd;
	} req = { .vcpu = { .vcpu = vcpu }, .cmd = { .event_id = id, .enable = enable } };

	return request( dom, KVMI_VCPU_CONTROL_EVENTS, &req, sizeof( req ), NULL, NULL );
}

int kvmi_control_cr( void *dom, unsigned short vcpu, unsigned int cr, bool enable )
{
	struct {
		struct kvmi_vcpu_hdr         vcpu;
		struct kvmi_vcpu_control_cr cmd;
	} req = { .vcpu = { .vcpu = vcpu }, .cmd = { .cr = cr, .enable = enable } };

	return request( dom, KVMI_VCPU_CONTROL_CR, &req, sizeof( req ), NULL, NULL );
}

int kvmi_control_msr( void *dom, unsigned short vcpu, unsigned int msr, bool enable )
{
	struct {
		struct kvmi_vcpu_hdr          vcpu;
		struct kvmi_vcpu_control_msr cmd;
	} req = { .vcpu = { .vcpu = vcpu }, .cmd = { .msr = msr, .enable = enable } };

	return request( dom, KVMI_VCPU_CONTROL_MSR, &req, sizeof( req ), NULL, NULL );
}

static void setup_kvmi_pause_vcpu_msg( struct kvmi_pause_vcpu_msg *msg, unsigned short vcpu )
{
	memset( msg, 0, sizeof( *msg ) );

	msg->hdr.id   = KVMI_VM_PAUSE_VCPU;
	msg->hdr.seq  = new_seq();
	msg->hdr.size = sizeof( *msg ) - sizeof( msg->hdr );

	msg->cmd.vcpu = vcpu;
}

int kvmi_queue_pause_vcpu( void *grp, unsigned short vcpu )
{
	struct kvmi_pause_vcpu_msg msg;

	setup_kvmi_pause_vcpu_msg( &msg, vcpu );

	return kvmi_batch_add( grp, &msg, sizeof( msg ), true );
}

int kvmi_pause_all_vcpus( void *dom, unsigned int count )
{
	struct kvmi_pause_vcpu_msg msg;
	unsigned int               vcpu;
	int                        err = -1;
	void *                     grp;

	if ( !count )
		return 0;

	/* the vCPU index is a 16-bit field in the KVMI ABI */
	if ( count > ( unsigned int )USHRT_MAX + 1 ) {
		errno = EINVAL;
		return -1;
	}

	grp = kvmi_batch_alloc( dom );
	if ( !grp )
		return -1;

	for ( vcpu = 0; vcpu < count; vcpu++ ) {
		setup_kvmi_pause_vcpu_msg( &msg, vcpu );

		msg.cmd.wait = 1;

		if ( kvmi_batch_add( grp, &msg, sizeof( msg ), true ) )
			goto out;
	}

	if ( kvmi_batch_commit( grp ) )
		goto out;

	err = 0;
out:
	kvmi_batch_free( grp );

	return err;
}

static void *alloc_kvmi_set_page_access_msg( unsigned long long int *gpa, unsigned char *access, unsigned short count,
                                             size_t *msg_size, unsigned short view )
{
	struct kvmi_set_page_access_msg *msg;
	unsigned int                     k;

	if ( view >= KVMI_MAX_VIEWS ) {
		errno = EINVAL;
		return NULL;
	}

	if ( count > ( KVMI_MSG_SIZE - ( sizeof( *msg ) - sizeof( msg->hdr ) ) ) /
	             sizeof( msg->cmd.entries[0] ) ) {
		errno = E2BIG;
		return NULL;
	}

	*msg_size = sizeof( *msg ) + count * sizeof( msg->cmd.entries[0] );
	msg       = calloc( 1, *msg_size );
	if ( !msg )
		return NULL;

	msg->hdr.id   = KVMI_VM_SET_PAGE_ACCESS;
	msg->hdr.seq  = new_seq();
	msg->hdr.size = *msg_size - sizeof( msg->hdr );

	msg->cmd.count = count;
	msg->cmd.view  = view;

	for ( k = 0; k < count; k++ ) {
		msg->cmd.entries[k].gpa    = gpa[k];
		msg->cmd.entries[k].access = access[k];
	}

	return msg;
}

int kvmi_set_page_access( void *dom, unsigned long long int *gpa, unsigned char *access, unsigned short count,
                          unsigned short view )
{
	void * msg;
	size_t msg_size;
	int    err = -1;

	msg = alloc_kvmi_set_page_access_msg( gpa, access, count, &msg_size, view );
	if ( msg ) {
		err = request_raw( dom, msg, msg_size, NULL, NULL );
		free( msg );
	}

	return err;
}

int kvmi_queue_page_access( void *grp, unsigned long long int *gpa, unsigned char *access, unsigned short count,
                            unsigned short view )
{
	struct kvmi_set_page_access_msg *msg;
	size_t                           msg_size;
	int                              err = -1;

	msg = alloc_kvmi_set_page_access_msg( gpa, access, count, &msg_size, view );
	if ( !msg )
		return -1;

	err = kvmi_batch_add( grp, msg, msg_size, true );

	free( msg );

	return err;
}

int kvmi_set_page_write_bitmap( void *dom, __u64 *gpa, __u32 *bitmap, unsigned short count )
{
	/* write bitmaps / SPP are not part of the current KVMI ABI */
	errno = ENOTSUP;
	return -1;
}

int kvmi_queue_spp_access( void *grp, __u64 *gpa, __u32 *bitmap, __u16 view, __u16 count )
{
	errno = ENOTSUP;
	return -1;
}

int kvmi_get_vcpu_count( void *dom, unsigned int *count )
{
	struct kvmi_vm_get_info_reply rpl;
	size_t                       received = sizeof( rpl );
	int                          err;

	err = request( dom, KVMI_VM_GET_INFO, NULL, 0, &rpl, &received );

	if ( !err )
		*count = rpl.vcpu_count;

	return err;
}

int kvmi_get_tsc_speed( void *dom, unsigned long long int *speed )
{
	struct kvmi_vcpu_hdr           req = { .vcpu = 0 };
	struct kvmi_vcpu_get_info_reply rpl;
	size_t                         received = sizeof( rpl );
	int                            err;

	err = request( dom, KVMI_VCPU_GET_INFO, &req, sizeof( req ), &rpl, &received );

	if ( !err )
		*speed = rpl.tsc_speed;

	return err;
}

int kvmi_get_cpuid( void *dom, unsigned short vcpu, unsigned int function, unsigned int index, unsigned int *eax,
                    unsigned int *ebx, unsigned int *ecx, unsigned int *edx )
{
	struct {
		struct kvmi_vcpu_hdr       vcpu;
		struct kvmi_vcpu_get_cpuid cmd;
	} req = { .vcpu = { .vcpu = vcpu }, .cmd = { .function = function, .index = index } };
	struct kvmi_vcpu_get_cpuid_reply rpl;
	size_t                           received = sizeof( rpl );
	int                              err;

	err = request( dom, KVMI_VCPU_GET_CPUID, &req, sizeof( req ), &rpl, &received );

	if ( !err ) {
		*eax = rpl.eax;
		*ebx = rpl.ebx;
		*ecx = rpl.ecx;
		*edx = rpl.edx;
	}

	return err;
}

int kvmi_get_mtrr_type( void *dom, unsigned long long int gpa, unsigned char *type )
{
	struct {
		struct kvmi_vcpu_hdr           vcpu;
		struct kvmi_vcpu_get_mtrr_type cmd;
	} req = { .vcpu = { .vcpu = 0 }, .cmd = { .gpa = gpa } };
	struct kvmi_vcpu_get_mtrr_type_reply rpl;
	size_t                               received = sizeof( rpl );
	int                                  err;

	err = request( dom, KVMI_VCPU_GET_MTRR_TYPE, &req, sizeof( req ), &rpl, &received );

	if ( !err )
		*type = rpl.type;

	return err;
}

static int request_varlen_response( struct kvmi_dom *dom, unsigned short msg_id, const void *src, size_t src_size,
                                    size_t *rpl_size )
{
	struct kvmi_msg_hdr req = { .id = msg_id, .seq = new_seq() };

	if ( kvmi_send_msg( dom, msg_id, req.seq, src, src_size ) )
		return -1;

	if ( recv_reply_header( dom, &req, rpl_size ) )
		return -1;

	if ( recv_error_code( dom, rpl_size ) )
		return -1;

	return 0;
}

int kvmi_get_xsave( void *dom, unsigned short vcpu, void *buffer, size_t buf_size )
{
	struct kvmi_vcpu_hdr req = { .vcpu = vcpu };

	return request( dom, KVMI_VCPU_GET_XSAVE, &req, sizeof( req ), buffer, &buf_size );
}

int kvmi_inject_exception( void *dom, unsigned short vcpu, unsigned long long int gva, unsigned int error,
                           unsigned char vector )
{
	struct {
		struct kvmi_vcpu_hdr              vcpu;
		struct kvmi_vcpu_inject_exception cmd;
	} req = { .vcpu = { .vcpu = vcpu }, .cmd = { .nr = vector, .error_code = error, .address = gva } };

	return request( dom, KVMI_VCPU_INJECT_EXCEPTION, &req, sizeof( req ), NULL, NULL );
}

/* KVMI physical-memory messages may not cross a guest page boundary.
 * A multi-page request is not atomic: earlier chunks may succeed before
 * a later chunk fails.  Keep the original public 16-bit size limit. */
int kvmi_read_physical( void *dom, unsigned long long int gpa, void *buffer, size_t size )
{
	unsigned char *out = buffer;

	if ( !size || size > UINT16_MAX || gpa > UINT64_MAX - ( size - 1 ) ) {
		errno = size > UINT16_MAX ? E2BIG : EINVAL;
		return -1;
	}
	while ( size ) {
		size_t chunk = MIN( size, 4096 - ( gpa & 4095 ) );
		size_t received = chunk;
		struct kvmi_vm_read_physical req = { .gpa = gpa, .size = chunk };

		if ( request( dom, KVMI_VM_READ_PHYSICAL, &req, sizeof( req ), out, &received ) )
			return -1;
		if ( received != chunk ) {
			errno = EPROTO;
			return -1;
		}
		gpa += chunk;
		out += chunk;
		size -= chunk;
	}
	return 0;
}

int kvmi_write_physical( void *dom, unsigned long long int gpa, const void *buffer, size_t size )
{
	const unsigned char *in = buffer;
	struct kvmi_vm_write_physical *req;

	if ( !size || size > UINT16_MAX || gpa > UINT64_MAX - ( size - 1 ) ) {
		errno = size > UINT16_MAX ? E2BIG : EINVAL;
		return -1;
	}
	req = malloc( sizeof( *req ) + 4096 );
	if ( !req )
		return -1;
	while ( size ) {
		size_t chunk = MIN( size, 4096 - ( gpa & 4095 ) );
		int err;

		memset( req, 0, sizeof( *req ) );
		req->gpa = gpa;
		req->size = chunk;
		memcpy( req->data, in, chunk );
		err = request( dom, KVMI_VM_WRITE_PHYSICAL, req, sizeof( *req ) + chunk, NULL, NULL );
		if ( err ) {
			free( req );
			return err;
		}
		gpa += chunk;
		in += chunk;
		size -= chunk;
	}
	free( req );
	return 0;
}

void *kvmi_map_physical_page( void *d, unsigned long long int gpa )
{
	struct kvmi_dom *dom = d;
	unsigned long long base = gpa & ~( unsigned long long )( pagesize - 1 );
	void *              addr;

	pthread_mutex_lock( &dom->lock );

	if ( dom->kvmmem_fd < 0 ) {
		pthread_mutex_unlock( &dom->lock );
		errno = ENODEV;
		return MAP_FAILED;
	}

	addr = mmap( NULL, pagesize, PROT_READ | PROT_WRITE, MAP_SHARED,
	             dom->kvmmem_fd, base );
	pthread_mutex_unlock( &dom->lock );

	if ( addr == MAP_FAILED )
		return MAP_FAILED;

	return ( char * )addr + ( gpa & ( pagesize - 1 ) );
}

int kvmi_unmap_physical_page( void *d, void *addr )
{
	if ( !addr || addr == MAP_FAILED ) {
		errno = EINVAL;
		return -1;
	}

	return munmap( ( void * )( ( unsigned long )addr &
	                           ~( unsigned long )( pagesize - 1 ) ),
	               pagesize );
}

static void *alloc_get_registers_req( unsigned short vcpu, struct kvm_msrs *msrs, size_t *req_size )
{
	struct {
		struct kvmi_vcpu_hdr      vcpu;
		struct kvmi_vcpu_get_registers regs;
	} * req;
	size_t max_nmsrs;

	/*
	 * The kernel rejects a request whose reply would not fit in a KVMI
	 * message: bound nmsrs by the reply size, not only by the request.
	 */
	max_nmsrs = ( KVMI_MSG_SIZE - sizeof( struct kvmi_error_code ) -
	              offsetof( struct kvmi_vcpu_get_registers_reply, msrs.entries ) ) /
	            sizeof( struct kvm_msr_entry );

	if ( msrs->nmsrs > max_nmsrs ||
	     msrs->nmsrs > ( KVMI_MSG_SIZE - sizeof( *req ) ) / sizeof( __u32 ) ) {
		errno = E2BIG;
		return NULL;
	}

	*req_size = sizeof( *req ) + sizeof( __u32 ) * msrs->nmsrs;
	req       = calloc( 1, *req_size );

	if ( req ) {
		unsigned int k = 0;

		req->vcpu.vcpu  = vcpu;
		req->regs.nmsrs = msrs->nmsrs;

		for ( ; k < msrs->nmsrs; k++ )
			req->regs.msrs_idx[k] = msrs->entries[k].index;
	}

	return req;
}

static int process_get_registers_reply( struct kvmi_dom *dom, size_t received, struct kvm_regs *regs,
                                        struct kvm_sregs *sregs, struct kvm_msrs *msrs, unsigned int *mode )
{
	struct kvmi_vcpu_get_registers_reply rpl;

	if ( received != sizeof( rpl ) + sizeof( struct kvm_msr_entry ) * msrs->nmsrs ) {
		consume_bytes( dom, received );
		errno = E2BIG;
		return -1;
	}

	if ( do_read( dom, &rpl, sizeof( rpl ) ) )
		return -1;

	if ( do_read( dom, &msrs->entries, sizeof( struct kvm_msr_entry ) * msrs->nmsrs ) )
		return -1;

	memcpy( regs, &rpl.regs, sizeof( *regs ) );
	memcpy( sregs, &rpl.sregs, sizeof( *sregs ) );
	*mode = rpl.mode;

	return 0;
}

int kvmi_get_registers( void *d, unsigned short vcpu, struct kvm_regs *regs, struct kvm_sregs *sregs,
                        struct kvm_msrs *msrs, unsigned int *mode )
{
	struct kvmi_dom *dom = d;
	void *           req;
	size_t           req_size;
	size_t           received;
	int              err = -1;

	req = alloc_get_registers_req( vcpu, msrs, &req_size );

	if ( !req )
		return -1;

	pthread_mutex_lock( &dom->lock );

	err = request_varlen_response( dom, KVMI_VCPU_GET_REGISTERS, req, req_size, &received );

	if ( !err )
		err = process_get_registers_reply( dom, received, regs, sregs, msrs, mode );

	pthread_mutex_unlock( &dom->lock );

	free( req );

	return err;
}

static void setup_kvmi_set_registers_msg( struct kvmi_set_registers_msg *msg, unsigned short vcpu,
                                          const struct kvm_regs *regs )
{
	memset( msg, 0, sizeof( *msg ) );

	msg->hdr.id   = KVMI_VCPU_SET_REGISTERS;
	msg->hdr.seq  = new_seq();
	msg->hdr.size = sizeof( *msg ) - sizeof( msg->hdr );

	msg->vcpu.vcpu = vcpu;
	msg->regs      = *regs;
}

int kvmi_queue_registers( void *grp, unsigned short vcpu, const struct kvm_regs *regs )
{
	struct kvmi_set_registers_msg msg;

	setup_kvmi_set_registers_msg( &msg, vcpu, regs );

	return kvmi_batch_add( grp, &msg, sizeof( msg ), true );
}

int kvmi_set_registers( void *dom, unsigned short vcpu, const struct kvm_regs *regs )
{
	struct kvmi_set_registers_msg msg;

	setup_kvmi_set_registers_msg( &msg, vcpu, regs );

	return request_raw( dom, &msg, sizeof( msg ), NULL, NULL );
}

static void setup_reply_header( struct kvmi_msg_hdr *hdr, unsigned int seq, size_t msg_size )
{
	memset( hdr, 0, sizeof( *hdr ) );

	hdr->id   = KVMI_VCPU_EVENT;
	hdr->seq  = seq;
	hdr->size = msg_size;
}

int kvmi_queue_reply_event( void *grp, unsigned int seq, const void *data, size_t data_size )
{
	struct kvmi_msg_hdr *hdr;
	size_t reply_size;
	int err;

	if ( data_size > KVMI_MSG_SIZE ) {
		errno = E2BIG;
		return -1;
	}
	reply_size = sizeof( *hdr ) + data_size;
	hdr = malloc( reply_size );
	if ( !hdr )
		return -1;
	setup_reply_header( hdr, seq, data_size );
	if ( data_size )
		memcpy( hdr + 1, data, data_size );
	err = kvmi_batch_add( grp, hdr, reply_size, false );
	free( hdr );
	return err;
}

int kvmi_reply_event( void *_dom, unsigned int seq, const void *data, size_t data_size )
{
	struct kvmi_dom *   dom = _dom;
	struct kvmi_msg_hdr hdr;
	struct iovec        iov[] = {
                { .iov_base = &hdr, .iov_len = sizeof( hdr ) },
                { .iov_base = ( void * )data, .iov_len = data_size },
	};
	int err;

	if ( data_size > KVMI_MSG_SIZE ) {
		errno = E2BIG;
		return -1;
	}
	setup_reply_header( &hdr, seq, data_size );

	pthread_mutex_lock( &dom->lock );

	err = do_write( dom, iov, 2, sizeof( hdr ) + data_size );

	pthread_mutex_unlock( &dom->lock );

	return err;
}

static int __kvmi_get_version( void *dom, unsigned int *version, struct kvmi_features *supported )
{
	struct kvmi_get_version_reply rpl;
	size_t                        received = sizeof( rpl );
	int                           err;

	err = request( dom, KVMI_GET_VERSION, NULL, 0, &rpl, &received );

	if ( !err ) {
		*version   = rpl.version;
		*supported = rpl.features;
	}

	return err;
}

int kvmi_get_version( void *dom, unsigned int *version )
{
	*version = ( ( struct kvmi_dom * )dom )->api_version;

	return 0;
}

static int get_features( void *dom, struct kvmi_features *features )
{
	unsigned int version;

	return __kvmi_get_version( dom, &version, features );
}

int kvmi_spp_support( void *dom, bool *supported )
{
	struct kvmi_features f;
	int                  err = get_features( dom, &f );

	if ( !err )
		*supported = f.spp != 0;

	return err;
}

int kvmi_ve_support( void *dom, bool *supported )
{
	struct kvmi_features f;
	int                  err = get_features( dom, &f );

	if ( !err )
		*supported = f.ve != 0;

	return err;
}

int kvmi_vmfunc_support( void *dom, bool *supported )
{
	struct kvmi_features f;
	int                  err = get_features( dom, &f );

	if ( !err )
		*supported = f.vmfunc != 0;

	return err;
}

int kvmi_eptp_support( void *dom, bool *supported )
{
	struct kvmi_features f;
	int                  err = get_features( dom, &f );

	if ( !err )
		*supported = f.eptp != 0;

	return err;
}

int kvmi_check_command( void *dom, int id )
{
	struct kvmi_vm_check_command req = { .id = id };

	return request( dom, KVMI_VM_CHECK_COMMAND, &req, sizeof( req ), NULL, NULL );
}

int kvmi_check_event( void *dom, int id )
{
	struct kvmi_vm_check_event req = { .id = id };

	return request( dom, KVMI_VM_CHECK_EVENT, &req, sizeof( req ), NULL, NULL );
}

int kvmi_control_vm_events( void *dom, int id, bool enable )
{
	struct kvmi_vm_control_events req = { .event_id = id, .enable = enable };

	return request( dom, KVMI_VM_CONTROL_EVENTS, &req, sizeof( req ), NULL, NULL );
}

static int kvmi_read_event_header( struct kvmi_dom *dom, unsigned int *id, unsigned int *size, unsigned int *seq,
                                   kvmi_timeout_t ms )
{
	struct kvmi_msg_hdr h;

	if ( __do_read( dom, &h, sizeof( h ), ms ) )
		return -1;

	*id   = h.id;
	*seq  = h.seq;
	*size = h.size;

	return 0;
}

static int kvmi_read_event( struct kvmi_dom *dom, kvmi_timeout_t ms )
{
	unsigned int msgid;
	unsigned int msgsize;
	unsigned int msgseq;

	if ( kvmi_read_event_header( dom, &msgid, &msgsize, &msgseq, ms ) )
		goto fail;

	if ( !is_event( msgid ) ) {
		errno = EINVAL;
		goto fail;
	}

	if ( kvmi_push_event( dom, msgseq, msgsize, ms ) )
		goto fail;
	return 0;

fail:
	/* The header or payload may have been partially consumed, and an
	 * unanswered vCPU event would otherwise leave the guest blocked. */
	shutdown( dom->fd, SHUT_RDWR );
	return -1;
}

static bool ring_has_complete_message( struct kvmi_dom *dom )
{
	size_t                cached = dom->tail - dom->head;
	struct kvmi_msg_hdr   h;

	if ( cached < sizeof( h ) )
		return false;

	memcpy( &h, dom->buff + dom->head, sizeof( h ) );

	return cached >= sizeof( h ) + h.size;
}

/*
 * Move whatever is available on the socket into the ring without blocking.
 * Returns the number of bytes added, 0 if nothing is available, -1 on error.
 */
static ssize_t fill_buffer_once( struct kvmi_dom *dom )
{
	size_t  space;
	ssize_t n;

	/* reclaim the consumed prefix so the ring does not fill up */
	if ( dom->head ) {
		memmove( dom->buff, dom->buff + dom->head,
		         dom->tail - dom->head );
		dom->tail -= dom->head;
		dom->head = 0;
	}

	space = sizeof( dom->buff ) - dom->tail;
	if ( !space ) {
		errno = ENOBUFS;
		return -1;
	}

	do {
		n = recv( dom->fd, dom->buff + dom->tail, space, MSG_DONTWAIT );
	} while ( n < 0 && errno == EINTR );

	if ( n > 0 ) {
		dom->tail += n;
	} else if ( !n ) {
		errno             = ENOTCONN;
		dom->disconnected = true;
	} else if ( errno == EAGAIN || errno == EWOULDBLOCK ) {
		n = 0;
	}

	return n < 0 ? -1 : n;
}

int kvmi_wait_event( void *d, kvmi_timeout_t ms )
{
	struct kvmi_dom *dom = d;

	for ( ;; ) {
		bool empty;
		int  err;

		pthread_mutex_lock( &dom->event_lock );
		empty = dom->events == NULL;
		pthread_mutex_unlock( &dom->event_lock );

		if ( !empty )
			return 0;

		/*
		 * Never block while holding dom->lock: another thread may
		 * need it to reply to an event, and the guest vCPU is blocked
		 * until that reply is sent.  Parse a message only when it is
		 * completely buffered, so nothing is lost if we have to wait.
		 */
		pthread_mutex_lock( &dom->lock );
		if ( ring_has_complete_message( dom ) ) {
			err = kvmi_read_event( dom, 0 );
			pthread_mutex_unlock( &dom->lock );
			return err;
		}
		pthread_mutex_unlock( &dom->lock );

		if ( do_wait( dom, false, ms, true ) )
			return -1;

		pthread_mutex_lock( &dom->lock );
		while ( ( err = fill_buffer_once( dom ) ) > 0 )
			;
		pthread_mutex_unlock( &dom->lock );

		if ( err < 0 && errno != EAGAIN && errno != EWOULDBLOCK )
			return -1;
	}
}

void kvmi_set_log_cb( kvmi_log_cb cb, void *ctx )
{
	log_cb  = cb;
	log_ctx = ctx;
}

int kvmi_get_maximum_gfn( void *dom, unsigned long long *gfn )
{
	struct kvmi_dom *d = dom;

	/*
	 * The current KVMI ABI has no GET_MAX_GFN command; use the maximum
	 * guest physical address advertised by QEMU during the handshake.
	 */
	if ( !d->hsk.max_gpa ) {
		errno = ENODATA;
		return -1;
	}

	*gfn = ( d->hsk.max_gpa - 1 ) >> 12;

	return 0;
}

int kvmi_get_next_available_gfn( void *dom, unsigned long long *gfn )
{
	/* not part of the current KVMI ABI */
	errno = ENOTSUP;
	return -1;
}

/* begin of VE related functions */
int kvmi_set_ve_info_page( void *dom, unsigned short vcpu, unsigned long long int gpa )
{
	/* not part of the current KVMI ABI */
	errno = ENOTSUP;
	return -1;
}

int kvmi_switch_ept_view( void *dom, unsigned short vcpu, unsigned short view )
{
	struct {
		struct kvmi_vcpu_hdr        vcpu;
		struct kvmi_vcpu_switch_view cmd;
	} req = { .vcpu = { .vcpu = vcpu }, .cmd = { .view = view } };

	return request( dom, KVMI_VCPU_SWITCH_VIEW, &req, sizeof( req ), NULL, NULL );
}

int kvmi_disable_ve( void *dom, unsigned short vcpu )
{
	/* not part of the current KVMI ABI */
	errno = ENOTSUP;
	return -1;
}

int kvmi_get_ept_view( void *dom, unsigned short vcpu, unsigned short *view )
{
	struct {
		struct kvmi_vcpu_hdr vcpu;
	} req = { .vcpu = { .vcpu = vcpu } };
	struct kvmi_vcpu_get_view_reply rpl;
	size_t                            received = sizeof( rpl );
	int                               err;

	err = request( dom, KVMI_VCPU_GET_VIEW, &req, sizeof( req ), &rpl, &received );
	if ( !err )
		*view = rpl.view;

	return err;
}

int kvmi_control_ept_view( void *dom, unsigned short vcpu, unsigned short view, bool visible )
{
	struct {
		struct kvmi_vcpu_hdr         vcpu;
		struct kvmi_vcpu_control_view cmd;
	} req = { .vcpu = { .vcpu = vcpu }, .cmd = { .view = view, .visible = visible } };

	return request( dom, KVMI_VCPU_CONTROL_VIEW, &req, sizeof( req ), NULL, NULL );
}

int kvmi_set_ept_page_conv( void *dom, unsigned short index, unsigned long long gpa, bool sve )
{
	/* not part of the current KVMI ABI */
	errno = ENOTSUP;
	return -1;
}

int kvmi_get_ept_page_conv( void *dom, unsigned short index, unsigned long long gpa, bool *sve )
{
	/* not part of the current KVMI ABI */
	errno = ENOTSUP;
	return -1;
}
/* end of VE related functions */

int kvmi_control_singlestep( void *dom, unsigned short vcpu, bool enable )
{
	struct {
		struct kvmi_vcpu_hdr                vcpu;
		struct kvmi_vcpu_control_singlestep cmd;
	} req = { .vcpu = { .vcpu = vcpu }, .cmd = { .enable = enable } };

	return request( dom, KVMI_VCPU_CONTROL_SINGLESTEP, &req, sizeof( req ), NULL, NULL );
}

int kvmi_get_xcr( void *dom, unsigned short vcpu, __u8 xcr, __u64 *value )
{
	struct {
		struct kvmi_vcpu_hdr     hdr;
		struct kvmi_vcpu_get_xcr cmd;
	} req = { .hdr = { .vcpu = vcpu }, .cmd = { .xcr = xcr } };
	struct kvmi_vcpu_get_xcr_reply rpl;
	int                            err;
	size_t                         received = sizeof( rpl );

	err = request( dom, KVMI_VCPU_GET_XCR, &req, sizeof( req ), &rpl, &received );
	if ( !err )
		*value = rpl.value;

	return err;
}

int kvmi_set_xsave( void *dom, unsigned short vcpu, const void *buffer, size_t size )
{
	struct kvmi_msg_hdr  hdr;
	struct kvmi_vcpu_hdr vcpu_hdr;
	struct iovec         iov[]    = {
                { .iov_base = &hdr, .iov_len = sizeof( hdr ) },
                { .iov_base = &vcpu_hdr, .iov_len = sizeof( vcpu_hdr ) },
                { .iov_base = ( void * )buffer, .iov_len = size },
	};
	size_t n          = sizeof( iov ) / sizeof( iov[0] );
	size_t total_size = sizeof( hdr ) + sizeof( vcpu_hdr ) + size;

	if ( size > KVMI_MSG_SIZE - sizeof( vcpu_hdr ) ) {
		errno = E2BIG;
		return -1;
	}

	memset( &hdr, 0, sizeof( hdr ) );

	hdr.id   = KVMI_VCPU_SET_XSAVE;
	hdr.seq  = new_seq();
	hdr.size = total_size - sizeof( hdr );

	memset( &vcpu_hdr, 0, sizeof( vcpu_hdr ) );

	vcpu_hdr.vcpu = vcpu;

	return request_iov( dom, iov, n, total_size, NULL, NULL );
}

int kvmi_translate_gva( void *dom, unsigned short vcpu, __u64 gva, __u64 *gpa )
{
	struct {
		struct kvmi_vcpu_hdr           vcpu;
		struct kvmi_vcpu_translate_gva cmd;
	} req = { .vcpu = { .vcpu = vcpu }, .cmd = { .gva = gva } };
	struct kvmi_vcpu_translate_gva_reply rpl;
	size_t                               received = sizeof( rpl );
	int                                  err;

	err = request( dom, KVMI_VCPU_TRANSLATE_GVA, &req, sizeof( req ), &rpl, &received );
	if ( !err )
		*gpa = rpl.gpa;

	return err;
}

int kvmi_change_gfn( void *dom, unsigned short vcpu, unsigned short view, __u64 old_gfn, __u64 new_gfn )
{
	/* not part of the current KVMI ABI */
	errno = ENOTSUP;
	return -1;
}

int kvmi_alloc_gfn( void *dom, __u64 gfn )
{
	/* not part of the current KVMI ABI */
	errno = ENOTSUP;
	return -1;
}

int kvmi_free_gfn( void *dom, __u64 gfn )
{
	/* not part of the current KVMI ABI */
	errno = ENOTSUP;
	return -1;
}

int kvmi_create_ept_view( void *dom, unsigned short *view )
{
	struct kvmi_vm_create_view_reply rpl;
	size_t                           received = sizeof( rpl );
	int                              err;

	if ( !view ) {
		errno = EINVAL;
		return -1;
	}

	err = request( dom, KVMI_VM_CREATE_VIEW, NULL, 0, &rpl, &received );
	if ( !err )
		*view = rpl.view;

	return err;
}

int kvmi_destroy_ept_view( void *dom, unsigned short view )
{
	struct kvmi_vm_destroy_view req = { .view = view };

	return request( dom, KVMI_VM_DESTROY_VIEW, &req, sizeof( req ), NULL, NULL );
}
