const std = @import("std");

/// Link the precompile C libraries: /opt/evm-deps static archives plus the
/// system libcrypto, libgmp and GNU libstdc++ (mcl is C++ built against
/// libstdc++, so Zig's bundled libc++ must not be used).
fn linkDeps(mod: *std.Build.Module) void {
    mod.addLibraryPath(.{ .cwd_relative = "/opt/evm-deps/lib" });
    mod.linkSystemLibrary("ckzg", .{ .preferred_link_mode = .static });
    mod.linkSystemLibrary("blst", .{ .preferred_link_mode = .static });
    mod.linkSystemLibrary("secp256k1", .{ .preferred_link_mode = .static });
    mod.linkSystemLibrary("mcl", .{ .preferred_link_mode = .static });
    mod.linkSystemLibrary("crypto", .{});
    mod.linkSystemLibrary("gmp", .{});
    mod.addObjectFile(.{ .cwd_relative = "/usr/lib/x86_64-linux-gnu/libstdc++.so.6" });
    // mcl's C++ code references _Unwind_Resume, which lives in libgcc_s.
    mod.addObjectFile(.{ .cwd_relative = "/usr/lib/x86_64-linux-gnu/libgcc_s.so.1" });
    mod.linkSystemLibrary("pthread", .{});
    mod.linkSystemLibrary("m", .{});
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.option(std.builtin.Optimize, "optimize", "debug, safe, fast (default) or small") orelse .fast;
    const exes = [_]struct { name: []const u8, root: []const u8 }{
        .{ .name = "guillotine-x86-tests", .root = "src/tests.zig" },
        .{ .name = "guillotine-x86-pre-tests", .root = "src/pre_test.zig" },
        .{ .name = "guillotine-x86-eest", .root = "src/eest.zig" },
        .{ .name = "guillotine-x86-bench", .root = "src/bench.zig" },
    };
    for (exes) |e| {
        const mod = b.createModule(.{
            .root_source_file = b.path(e.root),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        // The interpreter itself: raw x86-64 assembly.
        mod.addAssemblyFile(b.path("src/asm/evm.S"));
        linkDeps(mod);
        const exe = b.addExecutable(.{ .name = e.name, .root_module = mod });
        b.installArtifact(exe);
    }
}
