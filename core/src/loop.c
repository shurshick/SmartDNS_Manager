/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "dns_internal.h"
#define sigcontext sdm_sigcontext
#include <libucontext/libucontext.h>
#undef sigcontext
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>

/* Each lane owns its epoll descriptor and resumes its own stacks only.
 * A parked exchange keeps its validator, connection and absolute deadline.
 * No DNS/cache/health lock may be held at a suspension point. */
enum { STACK_BYTES=256*1024 };
struct dns_loop {
    libucontext_ucontext_t scheduler;
    int ep,notify;
    unsigned parked;
    atomic_bool pending;
};
struct continuation {
    struct dns_task state;
    libucontext_ucontext_t context;
    struct dns_worker *worker;
    void *stack;
    size_t bytes;
    uint64_t until,started,cpu,trim_at;
    int error;
    bool idle,ready,finished,initialized;
};
static _Thread_local struct continuation *running;

uint64_t task_cpu_us(void) {
    uint64_t now=clock_us(CLOCK_THREAD_CPUTIME_ID);
    return running ? running->cpu+(now-running->started) : now;
}

static void park(struct continuation *c,uint64_t ms) {
    c->until=dns_now_ms()+ms;
    c->cpu=task_cpu_us();
    c->error=errno;
    libucontext_swapcontext(&c->context,&c->worker->loop->scheduler);
}
int loop_idle(uint64_t ms) {
    struct continuation *c=running;
    c->idle=true;
    c->worker->loop->parked++;
    pthread_mutex_unlock(&c->worker->pool->mutex);
    park(c,ms);
    pthread_mutex_lock(&c->worker->pool->mutex);
    c->worker->loop->parked--;
    c->idle=false;
    return dns_now_ms()>=c->until ? ETIMEDOUT : 0;
}
static int suspend_io(struct pollfd *set,nfds_t count,int ms) {
    struct continuation *c=running;
    int ep=c->worker->loop->ep;
    if (dns_cancelled()) return poll(set,count,0);
    nfds_t n=0;
    for (;n<count;n++) {
        if (set[n].fd<0) continue;
        struct epoll_event e={.events=(unsigned)set[n].events,.data.ptr=c};
        if (epoll_ctl(ep,EPOLL_CTL_ADD,set[n].fd,&e)) break;
    }
    if (n==count) park(c,(unsigned)ms);
    for (nfds_t i=0;i<n;i++) if (set[i].fd>=0)
        epoll_ctl(ep,EPOLL_CTL_DEL,set[i].fd,NULL);
    if (n==count) return poll(set,count,0);
    uint64_t until=dns_now_ms()+(unsigned)ms;
    for (;;) {
        int result=poll(set,count,0);
        uint64_t now=dns_now_ms();
        if (result || now>=until || c->state.flush || dns_cancelled()) return result;
        park(c,until-now>5 ? 5 : until-now);
    }
}

static void entry(void) {
    struct continuation *c=running;
    worker_run(c->worker);
    c->finished=true;
    park(c,0);
}

/* Only sessions handled on this thread can wake a sibling operation. */
static void notify_task(struct dns_task *task) {
    struct continuation *c=(struct continuation *)task;
    c->ready=true;
    uint64_t one=1;
    while (write(c->worker->loop->notify,&one,sizeof(one))<0 && errno==EINTR) {}
}
void loop_drop(struct dns_worker *w) {
    if (w->task) {
        if (w->task->stack) munmap(w->task->stack,w->task->bytes);
        free(w->task); w->task=NULL;
    }
    if (w->number<WORKER_COUNT && w->loop) {
        if (w->loop->notify>=0) close(w->loop->notify);
        if (w->loop->ep>=0) close(w->loop->ep);
        free(w->loop); w->loop=NULL;
    }
}
int loop_add(struct dns_worker *w) {
    if (w->number<WORKER_COUNT) {
        struct dns_loop *l=w->loop=calloc(1,sizeof(*l));
        if (!l) return -1;
        atomic_init(&l->pending,false);
        l->ep=epoll_create1(EPOLL_CLOEXEC);
        l->notify=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
        struct epoll_event e={.events=EPOLLIN};
        if (l->notify<0 || l->ep<0 || epoll_ctl(l->ep,EPOLL_CTL_ADD,l->notify,&e)) goto fail;
    } else w->loop=w->pool->workers[w->number%WORKER_COUNT].loop;
    struct continuation *c=w->task=calloc(1,sizeof(*c));
    if (!c) goto fail;
    c->worker=w;
    c->state.suspend=suspend_io;
    c->state.notify=notify_task;
    long page=sysconf(_SC_PAGESIZE);
    if (page<=0) goto fail;
    c->bytes=STACK_BYTES+page;
    void *p=mmap(NULL,c->bytes,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if (p==MAP_FAILED) goto fail;
    c->stack=p;
    if (mprotect(p,page,PROT_NONE)) goto fail;
    return 0;
fail:
    loop_drop(w);
    return -1;
}

static bool signal_loop(struct dns_loop *l) {
    if (atomic_exchange(&l->pending,true)) return false;
    uint64_t one=1;
    while (write(l->notify,&one,sizeof(one))<0 && errno==EINTR) {}
    return true;
}

/* Under the queue lock. A busy lane checks the queue before it can park.
 * Growth and shutdown use an unconditional wake, including unstarted tasks. */
void loop_enqueue(struct worker_pool *pool) {
    bool single=pool->count==1 && !pool->jobs[0].probe && !pool->jobs[0].resume_at;
    for (unsigned i=0;i<WORKER_COUNT;i++) {
        struct dns_loop *l=pool->workers[i].loop;
        if (l->parked && signal_loop(l) && single) return;
    }
}
void loop_notify(struct worker_pool *pool) {
    for (unsigned i=0;i<WORKER_COUNT && i<pool->live;i++)
        signal_loop(pool->workers[i].loop);
}

static void trim_stack(struct continuation *c) {
    uint64_t now=dns_now_ms();
    if (now<c->trim_at) return;
    c->trim_at=now+1000;

    /* The scheduler owns the thread again. Keep the red zone and live frames. */
#if defined(__x86_64__)
    uintptr_t sp=(uintptr_t)c->context.uc_mcontext.gregs[REG_RSP];
#elif defined(__aarch64__)
    uintptr_t sp=c->context.uc_mcontext.sp;
#elif defined(__arm__)
    uintptr_t sp=c->context.uc_mcontext.arm_sp;
#elif defined(__mips__)
    /* Must match REG_OFFSET(29) in third_party/libucontext/arch/mips/defs.h. */
    _Static_assert(offsetof(libucontext_ucontext_t,uc_mcontext.gregs[29])==156,
                   "MIPS stack pointer offset mismatch");
    uintptr_t sp=(uintptr_t)c->context.uc_mcontext.gregs[29]; /* $sp */
#else
#error Unsupported continuation stack pointer
#endif
    size_t page=c->bytes-STACK_BYTES;
    uintptr_t base=(uintptr_t)c->stack+page;
    if (sp<=base+256 || sp>base+STACK_BYTES) return;
    size_t bytes=(sp-base-256)/page*page;
    if (bytes) madvise((void *)base,bytes,MADV_DONTNEED);
}

static void resume(struct continuation *c) {
    if (!c->initialized) {
        libucontext_getcontext(&c->context);
        c->context.uc_stack.ss_sp=(char *)c->stack+c->bytes-STACK_BYTES;
        c->context.uc_stack.ss_size=STACK_BYTES;
        c->context.uc_link=NULL;
        libucontext_makecontext(&c->context,entry,0);
        c->initialized=true;
    }
    running=c;
    dns_current=&c->state;
    c->started=clock_us(CLOCK_THREAD_CPUTIME_ID);
    errno=c->error;
    libucontext_swapcontext(&c->worker->loop->scheduler,&c->context);
    dns_current=NULL;
    running=NULL;
    if (!c->finished) trim_stack(c);
}
void *loop_run(void *opaque) {
    struct dns_worker *w=opaque;
    struct worker_pool *p=w->pool;
    struct dns_loop *l=w->loop;
    bool signal=true;
    for (;;) {
        struct continuation *list[WORKER_MAX/WORKER_COUNT];
        unsigned count=0;
        pthread_mutex_lock(&p->mutex);
        for (unsigned i=w->number;i<p->live;i+=WORKER_COUNT)
            if (!p->workers[i].exited) list[count++]=p->workers[i].task;
        pthread_mutex_unlock(&p->mutex);
        if (!count) return NULL;
        uint64_t next=dns_now_ms()+250;
        for (unsigned i=0;i<count;i++) {
            struct continuation *c=list[i];
            if (c->ready || (signal && (c->idle || stopping)) || c->until<=dns_now_ms()) {
                c->ready=false;
                resume(c);
            }
            if (c->finished) {
                pthread_mutex_lock(&p->mutex);
                c->worker->exited=true;
                pthread_mutex_unlock(&p->mutex);
                next=0;
            } else if (c->until<next) next=c->until;
        }
        uint64_t now=dns_now_ms();
        struct epoll_event events[32];
        int n=epoll_wait(l->ep,events,32,next>now ? (int)(next-now) : 0);
        signal=false;
        for (int i=0;i<n;i++) {
            struct continuation *c=events[i].data.ptr;
            if (c) c->ready=true;
            else {
                uint64_t value;
                while (read(l->notify,&value,sizeof(value))<0 && errno==EINTR) {}
                atomic_store(&l->pending,false);
                signal=true;
            }
        }
    }
}
