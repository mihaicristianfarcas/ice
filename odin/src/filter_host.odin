package ice

import "base:runtime"
import "core:sync"
import "core:thread"
import "core:time"

// The thread that the filter lives on. Whoever wants something from it sends mail, and never waits for it, with one
// exception: before a relay is closed, the filter has to have stopped handing connections to it.

Use_Relay :: struct { relay: ^Relay, done: ^sync.Sema }
Somebody_Is_There :: struct { is_there: bool }

Filter_Mail :: union {
	Set_Firewall, // it owns the policies from here on
	Set_Reading,
	Set_Watched,
	Give_Answer,
	Somebody_Is_There,
	Use_Relay,
}

// None of these may call the host. All are called on its thread, except that a relay tells from its own.
Host_Outlet :: struct {
	data:     rawptr,
	tells:    proc(data: rawptr, event: Event), // the receiver owns it
	asks:     proc(data: rawptr, ask: Ask), // the same
	ask_ends: proc(data: rawptr, id: u64),
	is_ready: proc(data: rawptr, can: Abilities, problem: string), // the text lives as long as the call. Again when there is a new problem
}

Filter_Host :: struct {
	allocator:  runtime.Allocator,
	system:     System_Filter,
	state:      rawptr, // the system's own
	filter:     ^Flow_Filter,
	outlet:     Host_Outlet,
	relay:      ^Relay, // nil: nobody reads along
	reading:    Reading_Policy, // as it was sent, whoever is there to read
	is_watched: bool,
	can:        Abilities,
	thread:     ^thread.Thread,
	mutex:      sync.Mutex, // for the mail only
	mail:       [dynamic]Filter_Mail,
	is_over:    bool, // with the mail
}

host_start :: proc(system: System_Filter, readers: Filter_Readers, outlet: Host_Outlet) -> ^Filter_Host {
	h := new(Filter_Host)
	h.allocator, h.system, h.outlet = context.allocator, system, outlet
	h.filter = filter_make({
		data     = h,
		tells    = proc(data: rawptr, event: Event) { host_tell(cast(^Filter_Host)data, event) },
		asks     = proc(data: rawptr, ask: Ask) { h := cast(^Filter_Host)data; h.outlet.asks(h.outlet.data, ask) },
		ask_ends = proc(data: rawptr, id: u64) { h := cast(^Filter_Host)data; h.outlet.ask_ends(h.outlet.data, id) },
		resumes  = proc(data: rawptr, id: u64, verdict: Open_Verdict, is_read: bool) { h := cast(^Filter_Host)data; h.system.resumes(h, id, verdict, is_read) },
		lets_go  = proc(data: rawptr, id: u64) { h := cast(^Filter_Host)data; h.system.lets_go(h, id) },
		cuts     = proc(data: rawptr, id: u64) { h := cast(^Filter_Host)data; h.system.cuts(h, id) },
	}, readers)
	h.thread = thread.create_and_start_with_poly_data(h, host_run)
	return h
}

// Everything goes on without it from here. Returns when nothing of it is left in the system.
host_stop :: proc(h: ^Filter_Host) {
	{
		// Woken under the lock: once the thread has read this, what wakes it can be gone.
		sync.guard(&h.mutex)
		h.is_over = true
		h.system.wakes(h)
	}
	thread.join(h.thread)
	thread.destroy(h.thread)
	for &m in h.mail do mail_free(&m)
	delete(h.mail)
	wire_free(&h.reading)
	filter_free(h.filter)
	free(h)
}

host_send :: proc(h: ^Filter_Host, mail: Filter_Mail) {
	sync.guard(&h.mutex)
	append(&h.mail, mail)
	h.system.wakes(h)
}

host_tell :: proc(h: ^Filter_Host, event: Event) { h.outlet.tells(h.outlet.data, event) }

host_clock :: proc() -> f64 { return f64(time.tick_now()._nsec) / 1e9 }

@(private = "file")
mail_free :: proc(m: ^Filter_Mail) {
	#partial switch &e in m {
	case Set_Firewall: wire_free(&e)
	case Set_Reading: wire_free(&e)
	case Use_Relay: if e.done != nil do sync.sema_post(e.done)
	}
}

@(private = "file")
host_run :: proc(h: ^Filter_Host) {
	context.allocator = h.allocator
	problem: string
	h.can, problem = h.system.opens(h)
	h.outlet.is_ready(h.outlet.data, h.can, problem)
	for host_mail(h) {
		filter_wake(h.filter, host_clock(), now_moment())
		due := h.filter.next_due
		h.system.waits(h, due == 0 ? -1 : max(0, due - host_clock()))
		free_all(context.temp_allocator)
	}
	filter_stop(h.filter, now_moment())
	h.system.closes(h)
}

// False when it is time to stop.
@(private = "file")
host_mail :: proc(h: ^Filter_Host) -> bool {
	mail: [dynamic]Filter_Mail
	{
		sync.guard(&h.mutex)
		if h.is_over do return false
		mail, h.mail = h.mail, {}
	}
	if len(mail) == 0 do return true
	defer delete(mail)
	has_changed, has_rules := false, false
	firewall := h.filter.rules.firewall
	has_new_firewall := false
	at, now := host_clock(), now_moment()
	for &m in mail {
		#partial switch &e in m {
		case Set_Firewall:
			if has_new_firewall do wire_free(&firewall)
			firewall, has_new_firewall, has_rules = e.policy, true, true
		case Set_Reading:
			wire_free(&h.reading)
			h.reading, has_rules = e.policy, true
		case Use_Relay:
			h.relay, has_rules = e.relay, true
			if e.relay == nil && e.done != nil {
				// Its sockets are in use until the system has heard of it.
				h.system.changes(h)
			}
			if e.done != nil do sync.sema_post(e.done)
		case Set_Watched: h.is_watched, has_changed = e.is_watched, true
		}
	}
	if has_rules {
		rules := Filter_Rules{has_new_firewall ? firewall : wire_copy(firewall), wire_copy(h.reading), h.relay != nil && .Read in h.can}
		// What the system can't hold back isn't promised.
		if .Block not_in h.can do rules.firewall.mode = .Watch
		filter_use(h.filter, rules, at, now)
		has_changed = true
	}
	if has_changed do if problem := h.system.changes(h); problem != "" do h.outlet.is_ready(h.outlet.data, h.can, problem)
	// Answers count with the rules that came with them.
	for m in mail do #partial switch e in m {
	case Give_Answer: filter_answer(h.filter, e.flow, e.allows, at, now)
	case Somebody_Is_There: filter_somebody(h.filter, e.is_there, at, now)
	}
	return true
}
