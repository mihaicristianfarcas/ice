package ice

import "core:crypto/x509"
import "core:fmt"
import "core:math/rand"
import "core:os"
import "core:strings"
import "core:testing"

@(private = "file")
folder_for :: proc(name: string) -> string {
	base, _ := os.temp_directory(context.temp_allocator)
	folder := fmt.tprintf("%s/ice-%s-%d", strings.trim_suffix(base, "/"), name, os.get_pid())
	os.remove_all(folder)
	os.make_directory(folder)
	return folder
}

@(test)
a_key_that_was_kept_comes_back_and_nobody_else_can_open_it :: proc(t: ^testing.T) {
	folder := folder_for("authority")
	defer os.remove_all(folder)
	_, ok, problem := authority_load(folder)
	testing.expect(t, !ok && problem == "", "there is none, so a new one may be made")
	made, bad := authority_make()
	defer authority_free(&made)
	testing.expect_value(t, bad, "")
	testing.expect_value(t, authority_save(folder, made), "")
	kept, is_kept, why := authority_load(folder)
	defer authority_free(&kept)
	testing.expect(t, is_kept && why == "")
	testing.expect(t, string(kept.certificate) == string(made.certificate) && string(kept.key) == string(made.key))
	files, _ := os.read_all_directory_by_path(folder, context.temp_allocator)
	testing.expect_value(t, len(files), 1)
	when ODIN_OS != .Windows do for file in files do testing.expect(t, file.mode == {.Read_User, .Write_User}, "only the reader may open it")
	authority_forget(folder)
	_, ok, problem = authority_load(folder)
	testing.expect(t, !ok && problem == "")
}

@(test)
a_key_that_cannot_be_read_is_not_taken_for_none :: proc(t: ^testing.T) {
	folder := folder_for("damaged")
	defer os.remove_all(folder)
	path := fmt.tprintf("%s/authority", folder)
	a, _ := authority_make()
	defer authority_free(&a)
	b, _ := authority_make()
	defer authority_free(&b)
	mixed := Authority{a.certificate, b.key}
	testing.expect_value(t, authority_save(folder, mixed), "")
	_, ok, problem := authority_load(folder)
	testing.expect(t, !ok && problem != "", "a key of another certificate")

	authority_save(folder, a)
	whole, _, _ := private_file_read(path, 64 * 1024)
	defer private_bytes_free(whole)
	for _ in 0 ..< 200 {
		broken := make([]u8, len(whole), context.temp_allocator)
		copy(broken, whole)
		if rand.int_max(2) == 0 do broken = broken[:rand.int_max(len(broken))]
		else do broken[rand.int_max(len(broken))] ~= u8(1 + rand.int_max(255))
		private_file_write(path, broken)
		got, is_fine, why := authority_load(folder)
		if is_fine do testing.expect(t, len(got.certificate) > 0 && len(got.key) > 0)
		else do testing.expect(t, why != "")
		authority_free(&got)
	}
}

when ODIN_OS != .Windows {
	@(test)
	forgetting_never_follows_a_link :: proc(t: ^testing.T) {
		folder := folder_for("link")
		defer os.remove_all(folder)
		other := fmt.tprintf("%s/other", folder)
		_ = os.write_entire_file(other, "keep me")
		_ = os.symlink(other, fmt.tprintf("%s/authority", folder))
		authority_forget(folder)
		_, ok, problem := authority_load(folder)
		testing.expect(t, !ok && problem != "", "a link is not a key")
		kept, _ := os.read_entire_file(other, context.temp_allocator)
		testing.expect_value(t, string(kept), "keep me")
	}
}

@(test)
a_certificate_says_what_the_mac_app_says :: proc(t: ^testing.T) {
	a, _ := authority_make()
	defer authority_free(&a)
	now := now_moment()
	root, err := x509.parse(a.certificate, context.temp_allocator)
	testing.expect_value(t, err, x509.Error.None)
	testing.expect(t, root.is_ca && root.version == 3 && root.key_usage == {.Key_Cert_Sign, .CRL_Sign} && !root.has_ext_key_usage)
	info := certificate_info(a.certificate, now)
	defer { wire_free(info); free(info) }
	testing.expect_value(t, info.subject, "Ice Local Inspection CA")
	testing.expect_value(t, info.organization, "Ice Network Observability")
	testing.expect(t, info.is_self_signed && !info.is_expired)
	testing.expect(t, abs(info.not_after - now - 3650 * 86_400) < 5 && abs(now - info.not_before - 3_600) < 5)

	s, ok := authority_signer(a)
	defer authority_signer_clear(&s)
	testing.expect(t, ok)
	long := strings.concatenate({strings.repeat("a", 60, context.temp_allocator), ".example.com"}, context.temp_allocator)
	serials: map[string]bool
	defer delete(serials)
	for name in ([?]string{"shop.example", long, "192.0.2.7", "2001:db8::7"}) {
		der := authority_leaf(&s, name, now, context.temp_allocator)
		leaf, err2 := x509.parse(der, context.temp_allocator)
		testing.expect_value(t, err2, x509.Error.None)
		testing.expect(t, !leaf.is_ca && leaf.key_usage == {.Digital_Signature} && leaf.ext_key_usage == {.Server_Auth} && !leaf.unhandled_critical)
		testing.expect(t, string(leaf.authority_key_id) == string(root.subject_key_id) && len(leaf.serial) == 16)
		serials[string(leaf.serial)] = true
		shown := certificate_info(der, now)
		defer { wire_free(shown); free(shown) }
		testing.expect_value(t, shown.subject, len(name) > 64 ? "Ice" : name)
		testing.expect_value(t, shown.issuer, "Ice Local Inspection CA")
		testing.expect(t, abs(shown.not_after - now - 30 * 86_400) < 5 && abs(now - shown.not_before - 86_400) < 5)
		if address, is_address := address_parse(name); is_address {
			testing.expect(t, len(leaf.dns_names) == 0 && len(leaf.ip_addresses) == 1 && string(leaf.ip_addresses[0]) == string(address.bytes[:address.is_v6 ? 16 : 4]))
		} else do testing.expect(t, len(leaf.dns_names) == 1 && leaf.dns_names[0] == name)
	}
	testing.expect_value(t, len(serials), 4)
}

@(test)
a_certificate_of_a_stranger_can_hold_anything :: proc(t: ^testing.T) {
	a, _ := authority_make()
	defer authority_free(&a)
	for _ in 0 ..< 2_000 {
		broken := make([]u8, len(a.certificate), context.temp_allocator)
		copy(broken, a.certificate)
		for _ in 0 ..< 1 + rand.int_max(4) do broken[rand.int_max(len(broken))] = u8(rand.int_max(256))
		if rand.int_max(3) == 0 do broken = broken[:rand.int_max(len(broken))]
		if info := certificate_info(broken, now_moment()); info != nil { wire_free(info); free(info) }
		free_all(context.temp_allocator)
	}
}

@(test)
a_name_for_a_certificate_is_only_ever_a_name :: proc(t: ^testing.T) {
	testing.expect_value(t, tls_name_of("Shop.Example."), "shop.example")
	testing.expect_value(t, tls_name_of("2001:DB8::1"), "2001:db8::1")
	for bad in ([?]string{"", ".", "a b", "*.example.com", "a\x00b", "a/b", "caf\xc3\xa9.example", "a:b"}) do testing.expect_value(t, tls_name_of(bad), "")
}
