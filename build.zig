const std = @import("std");

pub fn build(b: *std.Build) void {
    const bpf = b.addSystemCommand(&.{
        "zig",                "cc",
        "-Wall",              "-Wextra",
        "-target",            "bpfel-freestanding",
        "-mcpu=v1",           "-O2",
        "-g",                 "-I/usr/include",
        "-fno-unwind-tables", "-c",
    });
    bpf.addFileArg(b.path("bpf/egress.bpf.c"));
    bpf.addArg("-o");
    const egress_bpf_obj = bpf.addOutputFileArg("egress.bpf.o");
    const install_egress_bpf = b.addInstallFile(egress_bpf_obj, "bpf/egress.bpf.o");
    b.getInstallStep().dependOn(&install_egress_bpf.step);

    const bpf_chk = b.step("check-bpf", "Check BPF Compilation");
    bpf_chk.dependOn(&bpf.step);

    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const is_static = b.option(bool, "static", "Build a statically linked binary") orelse false;
    const version = detectVersion(b);

    const libbpf_c = b.addTranslateC(.{
        .root_source_file = b.path("src/libbpf_c.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    if (!is_static) {
        libbpf_c.linkSystemLibrary("bpf", .{});
    }

    const libbpf_module = libbpf_c.createModule();
    if (is_static) {
        for ([_][]const u8{
            "/usr/lib/libbpf.a",
            "/usr/lib/libelf.a",
            "/usr/lib/libzstd.a",
            "/usr/lib/libz.a",
        }) |path| {
            libbpf_module.addObjectFile(.{ .cwd_relative = path });
        }
        if (b.option([]const u8, "libgcc", "Path to libgcc.a")) |libgcc| {
            libbpf_module.addObjectFile(.{ .cwd_relative = libgcc });
        }
    }

    const mod = b.addModule("skope", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
    });
    mod.addAnonymousImport("egress.bpf.o", .{ .root_source_file = egress_bpf_obj });
    mod.addImport("libbpf", libbpf_module);

    const build_options = b.addOptions();
    build_options.addOption([]const u8, "version", version);

    const exe = b.addExecutable(.{
        .name = "skoped",
        .linkage = if (is_static) .static else null,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .strip = if (optimize != .debug) true else null,
            .imports = &.{
                .{ .name = "skope", .module = mod },
            },
        }),
    });
    exe.root_module.addOptions("build_options", build_options);

    b.installArtifact(exe);

    const run_step = b.step("run", "Run the app");
    const run_cmd = b.addRunArtifact(exe);
    run_step.dependOn(&run_cmd.step);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();

    const mod_tests = b.addTest(.{
        .root_module = mod,
    });
    const run_mod_tests = b.addRunArtifact(mod_tests);

    const exe_tests = b.addTest(.{
        .root_module = exe.root_module,
    });
    const run_exe_tests = b.addRunArtifact(exe_tests);

    const test_step = b.step("test", "Run tests");
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_exe_tests.step);
}

fn detectVersion(b: *std.Build) []const u8 {
    if (b.option([]const u8, "version", "Version string (defaults to git describe / dev)")) |v| {
        if (v.len > 0) return v;
    }
    var exit_code: u8 = 0;
    const out = b.runAllowFail(&.{ "git", "describe", "--tags", "--always", "--dirty" }, &exit_code, .ignore) catch {
        return "dev";
    };
    return std.mem.trimEnd(u8, out, "\r\n");
}
