const std = @import("std");

pub const Identity = union(enum) {
    pod: [36]u8,
    host: []const u8,
    unknown: u64,
};

pub fn parsePodUid(rel_path: []const u8) ?[36]u8 {
    var buffer: [36]u8 = undefined;
    var section_iter = std.mem.splitScalar(u8, rel_path, '/');
    const first = section_iter.next() orelse return null;
    if (!(std.mem.eql(u8, first, "kubepods") or std.mem.eql(u8, first, "kubepods.slice"))) {
        return null;
    }
    while (section_iter.next()) |slice| {
        // find the pod-36char pattern
        // first find the word pod
        if (std.mem.findLast(u8, slice, "pod")) |pod_pos| {
            const uuid_start = pod_pos + 3;
            if ((uuid_start + 36) > slice.len) {
                // uuid doesn't fit in the slice, ignore
                continue;
            }
            // check uuid now
            var is_uuid = true;
            for (slice[uuid_start .. uuid_start + 36], 0..) |c, i| {
                switch (i) {
                    8, 13, 18, 23 => if (!(c == '-' or c == '_')) {
                        is_uuid = false;
                        break;
                    },
                    else => if (!std.ascii.isHex(c)) {
                        is_uuid = false;
                        break;
                    },
                }
            }
            if (!is_uuid) {
                continue;
            }
            // check that it's either the end of the segment or there's a .slice after it.
            if (slice.len == uuid_start + 36) {
                std.mem.copyForwards(u8, &buffer, slice[uuid_start .. uuid_start + 36]);
                std.mem.replaceScalar(u8, &buffer, '_', '-');
                return buffer;
            }
            if (slice.len == uuid_start + 36 + 6) {
                if (std.mem.endsWith(u8, slice, ".slice")) {
                    std.mem.copyForwards(u8, &buffer, slice[uuid_start .. uuid_start + 36]);
                    std.mem.replaceScalar(u8, &buffer, '_', '-');
                    return buffer;
                }
            }
        }
    }
    return null;
}

test "parsePodUid table" {
    const Case = struct {
        name: []const u8,
        input: []const u8,
        want: ?[]const u8,
    };

    const cases = [_]Case{
        .{
            .name = "systemd guaranteed",
            .input = "kubepods.slice/kubepods-pod12345678_1234_5678_9abc_def012345678.slice/cri-containerd-abcdef.scope",
            .want = "12345678-1234-5678-9abc-def012345678",
        },
        .{
            .name = "systemd burstable",
            .input = "kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_1234_5678_9abc_def012345678.slice/cri-containerd-abcdef.scope",
            .want = "12345678-1234-5678-9abc-def012345678",
        },
        .{
            .name = "systemd besteffort",
            .input = "kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-podabcdef01_2345_6789_abcd_ef0123456789.slice/cri-containerd-999.scope",
            .want = "abcdef01-2345-6789-abcd-ef0123456789",
        },
        .{
            .name = "systemd pod slice dir itself",
            .input = "kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_1234_5678_9abc_def012345678.slice",
            .want = "12345678-1234-5678-9abc-def012345678",
        },
        .{
            .name = "cgroupfs burstable",
            .input = "kubepods/burstable/pod12345678-1234-5678-9abc-def012345678/abcdef123456",
            .want = "12345678-1234-5678-9abc-def012345678",
        },
        .{
            .name = "cgroupfs guaranteed",
            .input = "kubepods/pod12345678-1234-5678-9abc-def012345678/abcdef123456",
            .want = "12345678-1234-5678-9abc-def012345678",
        },
        .{
            .name = "empty path",
            .input = "",
            .want = null,
        },
        .{
            .name = "host systemd service",
            .input = "system.slice/tailscaled.service",
            .want = null,
        },
        .{
            .name = "non-k8s path containing 'pod'",
            .input = "user.slice/podman.service",
            .want = null,
        },
        .{
            .name = "kubepods root slice",
            .input = "kubepods.slice",
            .want = null,
        },
        .{
            .name = "kubepods burstable parent slice",
            .input = "kubepods.slice/kubepods-burstable.slice",
            .want = null,
        },
        .{
            .name = "non-hex characters in uuid",
            .input = "kubepods/burstable/podzzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz/cid",
            .want = null,
        },
        .{
            .name = "uuid too short (35 chars)",
            .input = "kubepods/pod12345678-1234-5678-9abc-def01234567/cid",
            .want = null,
        },
        .{
            .name = "wrong suffix (.scope instead of .slice)",
            .input = "kubepods.slice/kubepods-pod12345678_1234_5678_9abc_def012345678.scope/cid",
            .want = null,
        },
        .{
            .name = "fake kubepods prefix",
            .input = "kubepods-fake/pod12345678-1234-5678-9abc-def012345678/cid",
            .want = null,
        },
    };

    var failed: usize = 0;
    for (cases) |c| {
        const got = parsePodUid(c.input);
        const got_slice: ?[]const u8 = if (got) |*buf| buf[0..] else null;
        const ok = if (c.want) |w|
            (got_slice != null and std.mem.eql(u8, w, got_slice.?))
        else
            (got_slice == null);

        if (!ok) {
            std.debug.print("FAIL [{s}]\n  input: {s}\n  want:  {s}\n  got:   {s}\n", .{
                c.name,
                c.input,
                c.want orelse "null",
                got_slice orelse "null",
            });
            failed += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 0), failed);
}
