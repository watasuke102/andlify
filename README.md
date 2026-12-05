# Andlify

A library that provides a **non-root, ptrace-based chroot-like execution environment**

It enables the extraction of a Linux rootfs (supports `tar` and `tar.zst`) and allows dynamic ELF binaries to run directly on Android without requiring a rooted device.

The ptrace engine intercepts syscalls (such as `openat`, `chdir`, `execve`, etc.) and rewrites paths to seamlessly map interactions into the extracted rootfs, creating an isolated, native-like Linux environment.

Currently, Andlify is optimized for **arm64-v8a** architectures with `minSdk` and `targetSdk` set to **28**.

## Usage

### 1. Using from another Android Project (Gradle)

1. Add the JitPack repository to your root `settings.gradle.kts` or `build.gradle.kts`:
   ```kotlin
   dependencyResolutionManagement {
       repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
       repositories {
           google()
           mavenCentral()
           maven("https://jitpack.io")
       }
   }
   ```
2. Add the dependency to your app's `build.gradle.kts`:
   ```kotlin
   dependencies {
       implementation("com.github.watasuke102:andlify:TagOrCommitHash")
   }
   ```
3. Put `.tar.zst` formatted file to `src/main/assets/`

See `example/`.

### 2. Using from a C++ Project (CMake)

1. Add this repository as a Git submodule to your C++ project:
   ```bash
   git submodule add https://github.com/watasuke102/andlify.git 3rdparty/andlify
   ```
2. In your top-level `CMakeLists.txt`, include the repository directory:

   ```cmake
   add_subdirectory(3rdparty/andlify)
   add_executable(example main.cpp)
   target_link_libraries(example PRIVATE andlify_core)
   ```

3. Include the necessary headers (like `ptrace_engine.h` and `rootfs_extractor.h`) directly from `3rdparty/andlify/library/src/main/cpp` in your C++ code to invoke the engine natively.

### Battery status (`/sys/class/power_supply`, optional)

Android apps cannot read the host `/sys/class/power_supply`. Andlify can emulate it from `Intent.ACTION_BATTERY_CHANGED`, which requires a `Context`, so it is opt-in; without it, the environment sees the host directory.

- Kotlin: create `BatteryMonitor(context, rootfsPath)` on the main thread and `close()` it when it is no longer needed.
- C++: call `andlify::PublishBatteryIntent(env, intent, rootfs)` (`power_supply.h`) for every received `ACTION_BATTERY_CHANGED` intent, and `andlify::RemovePowerSupply(rootfs)` to stop.

The environment then sees `battery` (`type`, `status`, `health`, `present`, `capacity`, `technology`, `voltage_now`, `temp`, `cycle_count` when known, and `uevent`) and `ac`, `usb` and `wireless` (`type`, `online` and `uevent`) under `/sys/class/power_supply`. They are stored in `<canonical-rootfs>.andlify-power-supply`, beside the rootfs.

### Netlink

Android denies apps most netlink protocols. In the environment, `socket(AF_NETLINK, ...)` for a denied protocol fails with `EPROTONOSUPPORT`, as on a kernel built without it, instead of `EACCES`. Two denied protocols are emulated instead:

- `NETLINK_KOBJECT_UEVENT`: sockets work but never receive uevents, so libudev monitors (e.g. Waybar's battery module) start and their users fall back to polling.
- `NETLINK_GENERIC`: only the `nlctrl` family exists; resolving any other family fails with `ENOENT`.

Replies of emulated sockets are returned by `recvfrom`/`recvmsg` without making the socket readable for `poll`, so programs that wait for readiness before reading a reply hang (libnl and libmnl read replies directly).

---

## Architecture

- **`andlify_core`** (Static C++ Library): The heart of the ptrace interception, memory management, syscall rewriting, and rootfs extraction (`libarchive`, `libzstd`).
- **`andlify_chroot`** (Shared C++ Library): An Android-specific wrapper that exposes the `andlify_core` functions via JNI to Kotlin.
- **`example`**: An Android app demonstrating the rootfs extraction and a functioning chat-like shell UI.

## License

Dual-licensed; MIT (`LICENSE-MIT` or [The MIT License – Open Source Initiative](https://opensource.org/license/mit/)) or MIT SUSHI-WARE LICENSE (`LICENSE-MIT_SUSHI.md`)
