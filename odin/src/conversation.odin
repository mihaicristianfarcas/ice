package ice

// Puts both sides of a TCP or UDP conversation back together from captured packets: in order, and every byte once.

CONVERSATION_BYTES_MAX :: 2 * 1024 * 1024
@(private = "file")
TURN_BYTES_MAX :: 65_536
@(private = "file")
EARLY_MAX :: 256 // this many packets later, the missing one won't come any more

// What one side said until the other one did.
Conversation_Turn :: struct { number: u64, at: Moment, is_client: bool, bytes: [dynamic]u8 }

Conversation :: struct {
	client, server:             Address,
	client_port, server_port:   u16,
	transport:                  Transport,
	turns:                      [dynamic]Conversation_Turn,
	client_bytes, server_bytes: int,
	left_out:                   int, // bytes that were too many
	packets:                    int,
}

conversation_free :: proc(c: ^Conversation) {
	if c == nil do return
	for t in c.turns do delete(t.bytes)
	delete(c.turns)
	free(c)
}

@(private = "file")
Piece :: struct { sequence: u32, number: u64, at: Moment, bytes: []u8 }

// One side of a TCP conversation. Packets can arrive twice, overlap, or overtake each other.
@(private = "file")
Side :: struct {
	next:      u32, // the byte that is due
	is_known:  bool,
	is_client: bool,
	early:     [dynamic]Piece,
}

// nil when the packet is neither TCP nor UDP. The caller owns it. `rows` are all packets there are, in order.
conversation_make :: proc(target: ^Packet_Row, rows: []^Packet_Row) -> ^Conversation {
	ends, ok := packet_ends(&target.layers)
	if !ok do return nil
	if ends.from_port < 1024 && ends.to_port >= 1024 do ends = packet_ends_turned(ends)
	turned := packet_ends_turned(ends)
	mine := make([dynamic]^Packet_Row, context.temp_allocator)
	is_asked := false
	for row in rows {
		e := packet_ends(&row.layers) or_continue
		if e != ends && e != turned do continue
		append(&mine, row)
		// Whoever asks to connect began it, whatever the ports look like.
		if t, is_tcp := row.layers.transport.(Tcp_Layer); is_tcp && !is_asked && t.flags & (TCP_SYN | TCP_ACK) == TCP_SYN {
			if e != ends do ends, turned = turned, ends
			is_asked = true
		}
	}

	c := new_clone(Conversation{client = ends.from, server = ends.to, client_port = ends.from_port, server_port = ends.to_port, transport = ends.transport, packets = len(mine)})
	sides := [2]Side{{is_client = true}, {}}
	for &s in sides do s.early.allocator = context.temp_allocator
	for row in mine {
		e, _ := packet_ends(&row.layers)
		side := &sides[e == ends ? 0 : 1]
		piece := Piece{0, row.number, row.at, part_bytes(row.bytes, row.layers.payload)}
		if t, is_tcp := row.layers.transport.(Tcp_Layer); is_tcp {
			piece.sequence = t.sequence
			if t.flags & TCP_SYN != 0 {
				piece.sequence += 1
				side.next, side.is_known = piece.sequence, true
			}
			if len(piece.bytes) == 0 do continue
			if !side.is_known do side.next, side.is_known = piece.sequence, true
			append(&side.early, piece)
			side_take(c, side)
			if len(side.early) > EARLY_MAX do side_skip(c, side)
		} else if len(piece.bytes) > 0 {
			conversation_say(c, side.is_client, piece)
		}
	}
	// What is missing now was never captured.
	for &s in sides do for len(s.early) > 0 do side_skip(c, &s)
	return c
}

// Everything that follows without a gap.
@(private = "file")
side_take :: proc(c: ^Conversation, s: ^Side) {
	for i := 0; i < len(s.early); {
		p := s.early[i]
		if i32(p.sequence - s.next) > 0 { i += 1; continue }
		ordered_remove(&s.early, i)
		if known := int(s.next - p.sequence); known < len(p.bytes) {
			s.next = p.sequence + u32(len(p.bytes))
			p.bytes = p.bytes[known:]
			conversation_say(c, s.is_client, p)
			i = 0
		}
	}
}

// Goes on after a gap. At least one of the early ones is gone afterwards.
@(private = "file")
side_skip :: proc(c: ^Conversation, s: ^Side) {
	nearest := s.early[0].sequence
	for p in s.early do if p.sequence - s.next < nearest - s.next do nearest = p.sequence
	s.next = nearest
	side_take(c, s)
}

@(private = "file")
conversation_say :: proc(c: ^Conversation, is_client: bool, p: Piece) {
	bytes := p.bytes[:min(len(p.bytes), CONVERSATION_BYTES_MAX - c.client_bytes - c.server_bytes)]
	c.left_out += len(p.bytes) - len(bytes)
	if len(bytes) == 0 do return
	if is_client do c.client_bytes += len(bytes)
	else do c.server_bytes += len(bytes)
	if last := len(c.turns) - 1; last >= 0 && c.turns[last].is_client == is_client && len(c.turns[last].bytes) + len(bytes) <= TURN_BYTES_MAX {
		append(&c.turns[last].bytes, ..bytes)
		return
	}
	turn := Conversation_Turn{number = p.number, at = p.at, is_client = is_client}
	append(&turn.bytes, ..bytes)
	append(&c.turns, turn)
}
