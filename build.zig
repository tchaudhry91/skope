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

    const libbpf_c = b.addTranslateC(.{
        .root_source_file = b.path("src/libbpf_c.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    libbpf_c.linkSystemLibrary("bpf", .{});

    const libbpf_module = libbpf_c.createModule();

    const mod = b.addModule("argus", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
    });
    mod.addAnonymousImport("egress.bpf.o", .{ .root_source_file = egress_bpf_obj });
    mod.addImport("libbpf", libbpf_module);

    const exe = b.addExecutable(.{
        .name = "argus",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "argus", .module = mod },
            },
        }),
    });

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
