"""Process-local managed boundary context, never a model/session resource policy."""
import os
import select
import time
from weakref import finalize

from . import operation_state as fs

_ACTIVE = (None, None)


def _parent_stopped(identity):
    return fs.inspect_process(identity)['state'] in ('not_running', 'different_lifetime')


def watch_parent(identity):
    """Poll the verified parent lifetime on Linux and fall back to process inspection."""
    open_pidfd = getattr(os, 'pidfd_open', None)
    if open_pidfd is None or not fs.same_process_scope(identity) or not identity.get('lifetime'):
        return None
    pid = identity.get('pid')
    if type(pid) is not int or pid < 1:
        return None
    try:
        descriptor = open_pidfd(pid, 0)
    except OSError:
        return None

    accepted = False
    try:
        # Open before validating the lifetime. The descriptor preserves that process
        # identity even after its numeric PID is reused.
        if fs.inspect_process(identity)['state'] != 'running':
            return None

        def stopped():
            try:
                poll = select.poll()
                poll.register(descriptor, select.POLLIN)
                events = poll.poll(0)
            except OSError:
                return _parent_stopped(identity)
            if not events:
                return False
            if events[0][1] & (select.POLLIN | select.POLLHUP):
                return True
            return _parent_stopped(identity)

        finalize(stopped, os.close, descriptor)
        accepted = True
        return stopped
    finally:
        if not accepted:
            os.close(descriptor)


def install(value):
    global _ACTIVE
    _ACTIVE = (value, watch_parent(value['parent']) if value else None)


def current():
    return _ACTIVE[0]


def stop(context=None, *, parent_stopped=None):
    if context is None:
        context, parent_stopped = _ACTIVE
    if not context:return None
    markers=list(context.get('cancel_files',[]))
    if context.get('cancel_file'):markers.append(context['cancel_file'])
    if any(fs.safe(path).exists() for path in markers):return 'cancelled'
    if time.monotonic()>=context['deadline']:return 'timeout'
    stopped = _parent_stopped(context['parent']) if parent_stopped is None else parent_stopped()
    if stopped:
        return 'timeout'
    return None


def attach(value):
    active = current()
    if not active:return value
    return dict(value,kernel_call_id=active['call_id'],kernel_limits=dict(memory_bytes=active['limits']['memory_bytes'],
        memory_scope='controller and descendant Windows Jobs' if os.name=='nt' else 'per-process inherited address space; aggregate tree memory unknown',
        time_scope='admission, engine/replay and finalization; transport I/O separately bounded by size',
        model_harness_resources='unknown and outside this boundary'))
