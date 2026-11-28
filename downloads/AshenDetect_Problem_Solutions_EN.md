# Ashen Detect 2.0 — Detection Guide & Problem Solutions (English)

> **Checked APK:** `com.ashen.detect` version 2.0 (version code 20)  
> **Coverage:** 275 registered checks in 11 categories  
> **Basis:** Static inspection of the APK's registry, built-in check explanations, and decompiled application code  
> **Status:** Reference only; results vary by device, ROM, Android version, permissions, and current runtime state

This is an independent guide for **Ashen Detect**, not a renamed Chunqiu document. Its structure is inspired by the community guide format, while every check ID, title, category, risk level, and built-in explanation below comes from the Ashen Detect 2.0 APK.

---

<details><summary><b>Disclaimer and safe-use notes</b></summary>

1. **Purpose:** Use this guide for device auditing, development, restoring a trusted stock environment, and investigating false positives. It does not guarantee a particular score or result.
2. **No universal fix:** Root, kernel, TEE, mount, timing, and hardware results depend on the whole device state. Changing one visible property rarely repairs the underlying cause.
3. **High-risk operations:** Flashing boot/vbmeta/vendor images, locking a bootloader, changing keys, or modifying partitions can permanently brick a device or erase data. Back up first and use only exact official images for the model.
4. **Do not lock a modified device:** Never lock the bootloader until every partition and the complete boot chain are verified stock.
5. **False positives are possible:** Legitimate accessibility services, VPNs, custom DNS, third-party keyboards, split APKs, tablets, vendor ROM behavior, and timing variation can produce hits.
6. **Remediation approach:** The recommended solutions prioritize disabling modification tools and restoring genuine stock configuration. Adding more spoofing or concealment layers can create additional inconsistent evidence.
7. **Localized APK:** The English build is necessarily signed with a new localization certificate. Installation-source and signature-related results should be interpreted with that fact in mind.

</details>

## General troubleshooting

1. **Save the evidence first.** Expand each hit and record its path, package, property, process, value, or exception before changing the device.
2. **Establish a clean baseline.** Reboot into normal mode, wait several minutes, stop debuggers/VPNs/profilers, and scan while the device is idle.
3. **Change one variable at a time.** Disable one owning module or setting, reboot when required, and rescan. Do not apply multiple property and mount changes simultaneously.
4. **Handle the underlying layer first.** Resolve root/kernel/boot and key-attestation issues before mount, property, or timing side effects.
5. **Distinguish Hit, Suspect, and Unknown.** An unreadable value, unsupported API, permission restriction, timeout, or execution exception is not equivalent to confirmed tampering.
6. **Retest on stock.** If a result persists on fully official firmware with no modules, compare with another unit of the exact model and preserve the evidence as a possible app compatibility issue.

### Notes for the English localized build

- `app.installer`: manual/ADB installation can legitimately be reported as sideloading.
- `app.signature`: the English APK has a different certificate from the original. The decompiled 2.0 body reads the installed signing certificates and reports whether they are readable; the built-in explanation nevertheless describes signature mismatch as repackaging evidence.
- `app.split_apk`: split delivery can be legitimate and should not automatically be treated as modification.

## Risk labels

The labels below are Ashen Detect's own heuristic priorities, not CVSS scores. **INFO** and **LOW** often describe configuration or capability; **MEDIUM** and **HIGH** call for review; **CRITICAL** indicates a strong signal within the app's model, but still requires context.

## Table of contents

- [1. Root &amp; Superuser — 47 checks](#root)
- [2. Injection &amp; Hook Frameworks — 45 checks](#hook)
- [3. Kernel &amp; System Integrity — 32 checks](#kernel)
- [4. Debugging &amp; Runtime — 19 checks](#debug)
- [5. Virtualization &amp; Cloud Devices — 22 checks](#virtual)
- [6. Properties &amp; Identity Consistency — 21 checks](#env)
- [7. Keys &amp; Integrity Attestation — 16 checks](#key)
- [8. Apps &amp; Accessibility — 22 checks](#app)
- [9. Hardware &amp; Sensors — 20 checks](#hardware)
- [10. Network &amp; Configuration — 17 checks](#network)
- [11. Side Channels &amp; Kernel Rendering — 14 checks](#sidechannel)

---

# Detection items

<a id="root"></a>

## 1. Root &amp; Superuser (ROOT)

Root managers, SU artifacts, mounts, unlocked boot state, elevated privileges, and root-related residue.

<details><summary><b>Root/SU path detection</b> — CRITICAL</summary>

**Check ID:** `root.su_path`  
**Risk:** **CRITICAL**  
**Registry definition:** `RootChecksKt.java:28`

#### Detection method and meaning

Remove leftover su binaries and root managers, or configure a root-hiding solution and its hiding policy correctly.

#### Solution

Unroot with the root manager's official uninstall/restore procedure, remove leftover SU binaries only through a verified stock firmware restore, and reboot. Do not delete arbitrary system files individually.

</details>

<details><summary><b>SU Privilege Escalation Test</b> — CRITICAL</summary>

**Check ID:** `root.su_exec`  
**Risk:** **CRITICAL**  
**Registry definition:** `RootChecksKt.java:36`

#### Detection method and meaning

Check whether su actually returns uid=0; successful privilege escalation means root is fully exposed.

#### Solution

If `su` returns `uid=0`, root is genuinely available. Revoke Ashen Detect's root grant and fully unroot for a clean baseline; merely denying one app's root request may not remove other root evidence.

</details>

<details><summary><b>Root mount detection</b> — HIGH</summary>

**Check ID:** `root.mount_su`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:44`

#### Detection method and meaning

Check whether partitions such as /system are remounted by the root scheme in tmpfs/overlay mode

#### Solution

Disable modules that remount or modify `/system`, restore the original mount configuration, and reboot. Restore the stock boot image if the root mount remains.

</details>

<details><summary><b>Magisk detection</b> — CRITICAL</summary>

**Check ID:** `root.magisk_path`  
**Risk:** **CRITICAL**  
**Registry definition:** `RootChecksKt.java:52`

#### Detection method and meaning

Hide /data/adb/magisk and magisk binaries; enable DenyList or equivalent hiding

#### Solution

Use Magisk's complete uninstall option and restore the stock boot/init_boot image. Verify that no manager-specific files remain in the expanded evidence.

</details>

<details><summary><b>Magisk temporary variables</b> — MEDIUM</summary>

**Check ID:** `root.magisk_prop`  
**Risk:** **MEDIUM**  
**Registry definition:** `RootChecksKt.java:60`

#### Detection method and meaning

Clean up temporary properties set by Magisk (MAGISK_VER / MAGISK_VER_CODE etc.)

#### Solution

Reflash the stock boot image or fully uninstall Magisk to remove its boot-time properties. Avoid replacing them with additional spoofed properties.

</details>

<details><summary><b>Magisk temporary directory</b> — MEDIUM</summary>

**Check ID:** `root.magisk_tmpdir`  
**Risk:** **MEDIUM**  
**Registry definition:** `RootChecksKt.java:68`

#### Detection method and meaning

Delete temporary mount points such as /sbin/.magisk, /dev/.magisk, etc.

#### Solution

Fully uninstall Magisk and reboot so its temporary mount points are torn down. Inspect any remaining path shown in the result before removing leftovers.

</details>

<details><summary><b>Magisk application communication authorization</b> — HIGH</summary>

**Check ID:** `root.magisk_socket`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:76`

#### Detection method and meaning

Check whether the unix socket of magiskd exists; if it exists, it means the daemon is running.

#### Solution

Stop and remove the Magisk daemon by performing a complete uninstall and reboot. A running daemon socket cannot be treated as a harmless file leftover.

</details>

<details><summary><b>Magisk database</b> — HIGH</summary>

**Check ID:** `root.magisk_db`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:84`

#### Detection method and meaning

magisk.db records the superuser authorization list. If it exists, it means that root has been configured.

#### Solution

A complete Magisk uninstall should remove its authorization database. Back up required data first, then restore stock and verify the reported path.

</details>

<details><summary><b>KernelSU detection</b> — CRITICAL</summary>

**Check ID:** `root.ksu`  
**Risk:** **CRITICAL**  
**Registry definition:** `RootChecksKt.java:92`

#### Detection method and meaning

KernelSU is kernel-level; detection requires checking for an unpatched kernel or SUSFS-based hiding.

#### Solution

Restore the device's original, unpatched kernel/boot image and remove KernelSU modules. Reboot and confirm that no KernelSU daemon or package remains.

</details>

<details><summary><b>KernelSU native interface detection</b> — CRITICAL</summary>

**Check ID:** `root.ksu_native`  
**Risk:** **CRITICAL**  
**Registry definition:** `RootChecksKt.java:100`

#### Detection method and meaning

KernelSU communicates with the kernel through a prctl magic number; a responsive interface indicates kernel-level installation.

#### Solution

The kernel itself is responding to the KernelSU interface. Reflash the exact stock kernel/boot image; changing app settings cannot remove this kernel feature.

</details>

<details><summary><b>KernelSU authorization list</b> — HIGH</summary>

**Check ID:** `root.ksu_allowlist`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:108`

#### Detection method and meaning

The allowlist identifies apps granted root access and is a strong indicator.

#### Solution

Remove KernelSU and its authorization data through a clean stock restoration. Preserve any needed module data before uninstalling.

</details>

<details><summary><b>APatch detection</b> — CRITICAL</summary>

**Check ID:** `root.apatch`  
**Risk:** **CRITICAL**  
**Registry definition:** `RootChecksKt.java:116`

#### Detection method and meaning

APatch uses kernel patches and modules; check /data/adb/ap and the apd daemon.

#### Solution

Remove APatch modules and restore the original unpatched boot/kernel image, then reboot. Also remove the manager if you want a stock baseline.

</details>

<details><summary><b>SUSFS/kernel-level hiding scheme</b> — CRITICAL</summary>

**Check ID:** `root.susfs`  
**Risk:** **CRITICAL**  
**Registry definition:** `RootChecksKt.java:124`

#### Detection method and meaning

SUSFS conceals mounts and paths; check its device nodes and module directories.

#### Solution

Disable SUSFS-related modules and restore an official kernel without the SUSFS patch. Reboot before rescanning.

</details>

<details><summary><b>Root property detection</b> — HIGH</summary>

**Check ID:** `root.props`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:132`

#### Detection method and meaning

ro.debuggable=1, ro.secure=0, and test-keys are root-related properties directly flagged by risk-control systems.

#### Solution

Restore official boot and system properties through stock firmware. Values such as `ro.debuggable=1`, `ro.secure=0`, or `test-keys` indicate a non-production build or modified boot chain.

</details>

<details><summary><b>init phase root service</b> — HIGH</summary>

**Check ID:** `root.env_init`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:140`

#### Detection method and meaning

magiskd, daemonsu, or su entries in init.svc.* indicate that a root daemon starts at boot.

#### Solution

Remove the root service by uninstalling its root solution and restoring stock init/boot images. Reboot and verify that the named `init.svc.*` service is gone.

</details>

<details><summary><b>Root process detection</b> — HIGH</summary>

**Check ID:** `root.process`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:148`

#### Detection method and meaning

Scan the process table to identify root daemons such as magiskd / ksud / daemonsu

#### Solution

Identify the daemon named in the evidence, stop its root/hiding framework, and perform a complete uninstall and reboot.

</details>

<details><summary><b>System partition read-write mount</b> — HIGH</summary>

**Check ID:** `root.system_rw`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:156`

#### Detection method and meaning

A read-write system partition is direct evidence of root modification.

#### Solution

Restore the normal read-only system mount and official boot configuration. A full stock firmware reinstall is the reliable fix if the partition remains writable.

</details>

<details><summary><b>Bind Mount Check</b> — HIGH</summary>

**Check ID:** `root.bind_mount`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:164`

#### Detection method and meaning

Hiding modules commonly use bind mounts to conceal paths; bind-mount counts are a key indicator.

#### Solution

Disable bind-mount and system-replacement modules one at a time, reboot, and identify the module responsible. For a clean baseline, remove them all and restore stock mounts.

</details>

<details><summary><b>Overlay mount detection</b> — HIGH</summary>

**Check ID:** `root.overlay_mount`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:172`

#### Detection method and meaning

OverlayFS is often used to inject files without changing the original partition.

#### Solution

Disable OverlayFS/magic-mount modules and restore the stock boot configuration. Reboot before checking the mount table again.

</details>

<details><summary><b>Mount ID hole detection</b> — MEDIUM</summary>

**Check ID:** `root.mount_id_gap`  
**Risk:** **MEDIUM**  
**Registry definition:** `RootChecksKt.java:180`

#### Detection method and meaning

Gaps in mountinfo mount IDs may indicate that a hiding module unmounted its own mount points.

#### Solution

Remove mount-hiding and metamodule modifications, restore default module mounting, and reboot. Repeat on a stock ROM if the gap persists because mount-ID behavior can vary by ROM.

</details>

<details><summary><b>Mount view consistency</b> — HIGH</summary>

**Check ID:** `root.mount_view`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:188`

#### Detection method and meaning

Compare /proc/mounts with /proc/self/mountinfo; simultaneous tampering indicates mount-layer concealment.

#### Solution

Disable mount interception/hiding modules and reboot. If `/proc/mounts` and `mountinfo` still disagree on stock firmware, save both views as false-positive evidence.

</details>

<details><summary><b>Root manager package name</b> — CRITICAL</summary>

**Check ID:** `root.pkg_manager`  
**Risk:** **CRITICAL**  
**Registry definition:** `RootChecksKt.java:196`

#### Detection method and meaning

Managers such as Magisk / KernelSU / APatch / LSPosed are included in the list of installed packages

#### Solution

Uninstall the root or hook manager named in the result. This alone does not unroot the kernel, so also restore the corresponding stock boot image.

</details>

<details><summary><b>Hiding-Module Directory Check</b> — HIGH</summary>

**Check ID:** `root.hide_applist`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:204`

#### Detection method and meaning

Hiding modules move target-app directories out of view; check access to known hiding directories.

#### Solution

Disable and uninstall the app-hiding module, remove its configuration through its supported uninstall process, and reboot.

</details>

<details><summary><b>Package Names and Leftover Data</b> — MEDIUM</summary>

**Check ID:** `root.pkg_residue`  
**Risk:** **MEDIUM**  
**Registry definition:** `RootChecksKt.java:212`

#### Detection method and meaning

Check /data/data for directories left behind by uninstalled root tools.

#### Solution

Back up needed data, uninstall the associated root tool completely, and remove only confirmed leftover data belonging to that tool. Do not delete unrelated `/data/data` directories.

</details>

<details><summary><b>Module directory detection</b> — CRITICAL</summary>

**Check ID:** `root.module_dir`  
**Risk:** **CRITICAL**  
**Registry definition:** `RootChecksKt.java:220`

#### Detection method and meaning

The number and contents of module directories are direct evidence of device modification.

#### Solution

Disable and remove all root modules, then verify that their directories are removed by the manager's uninstall process. Restore stock boot images afterward.

</details>

<details><summary><b>data/adb script remnants</b> — HIGH</summary>

**Check ID:** `root.adb_scripts`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:228`

#### Detection method and meaning

Scripts in post-fs-data.d or service.d execute at boot and indicate persistence.

#### Solution

Review the named script in `post-fs-data.d` or `service.d`, disable its owning module, and remove the script through that module. Reboot to stop its boot-time effects.

</details>

<details><summary><b>Bootloader unlock detection</b> — CRITICAL</summary>

**Check ID:** `root.bootloader`  
**Risk:** **CRITICAL**  
**Registry definition:** `RootChecksKt.java:236`

#### Detection method and meaning

ro.boot.verifiedbootstate is not green or flash.locked=0 means the bootloader is unlocked

#### Solution

For a genuinely locked/green result, restore every partition to the exact official firmware and then follow the manufacturer's locking procedure. Locking with any modified image can brick the device.

</details>

<details><summary><b>OEM unlock status</b> — HIGH</summary>

**Check ID:** `root.oem_unlock`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:244`

#### Detection method and meaning

sys.oem_unlock_allowed=1 means OEM unlocking is allowed, which is a prerequisite for flashing

#### Solution

Disable OEM unlocking in Developer options if you do not need it. This setting does not relock an already unlocked bootloader and may not clear other boot-state checks.

</details>

<details><summary><b>Secure Boot Check</b> — MEDIUM</summary>

**Check ID:** `root.secure_boot`  
**Risk:** **MEDIUM**  
**Registry definition:** `RootChecksKt.java:252`

#### Detection method and meaning

Cross-check with bootloader status; disabled Secure Boot means the boot chain can be replaced.

#### Solution

Restore official signed boot images and the original verified-boot configuration. Resolve the bootloader and key-attestation entries together rather than changing isolated properties.

</details>

<details><summary><b>Safe mode detection</b> — LOW</summary>

**Check ID:** `root.safemode`  
**Risk:** **LOW**  
**Registry definition:** `RootChecksKt.java:260`

#### Detection method and meaning

Safe mode temporarily disables all modules.

#### Solution

Reboot into normal Android mode. Safe mode itself is not root and should be treated as a temporary state.

</details>

<details><summary><b>Leftover System Images Check</b> — MEDIUM</summary>

**Check ID:** `root.image_residue`  
**Risk:** **MEDIUM**  
**Registry definition:** `RootChecksKt.java:268`

#### Detection method and meaning

Flashing remnants: boot/recovery image backups and OTA packages under /data.

#### Solution

Back up personal data and remove only known boot/recovery backups or OTA leftovers identified in the evidence. Keep files required for recovery until stock restoration is complete.

</details>

<details><summary><b>Ported ROM Artifact Check</b> — MEDIUM</summary>

**Check ID:** `root.port_image`  
**Risk:** **MEDIUM**  
**Registry definition:** `RootChecksKt.java:276`

#### Detection method and meaning

Common ported-ROM artifacts include custom system.prop files and porting marker files.

#### Solution

Install the official, unmodified ROM made for the exact model instead of a ported image. Property edits do not make a ported partition stock.

</details>

<details><summary><b>Vold isolation property detection</b> — MEDIUM</summary>

**Check ID:** `root.vold_isolation`  
**Risk:** **MEDIUM**  
**Registry definition:** `RootChecksKt.java:284`

#### Detection method and meaning

Unexpected vold isolation properties are usually associated with storage redirection or app cloning.

#### Solution

Disable storage redirection, app cloning, and vold isolation in the owning app, then reboot. Restore the stock ROM if the property remains on an otherwise unmodified device.

</details>

<details><summary><b>Knox Warranty Check (Samsung)</b> — HIGH</summary>

**Check ID:** `root.knox`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:292`

#### Detection method and meaning

A tripped Knox warranty bit (0x1) indicates previous rooting or unofficial firmware flashing.

#### Solution

A tripped Samsung Knox warranty fuse is normally irreversible and is not repaired by reinstalling firmware. Treat it as historical evidence; do not attempt to alter warranty hardware state.

</details>

<details><summary><b>Linux Capability Elevation Check</b> — HIGH</summary>

**Check ID:** `root.capabilities`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:300`

#### Detection method and meaning

CapEff containing CAP_SYS_ADMIN or CAP_DAC_OVERRIDE indicates privileges beyond a normal app sandbox.

#### Solution

Run the app normally from the primary Android user, not through root, a privileged service, or a container. Remove the privilege/container layer and restart the app.

</details>

<details><summary><b>Process UID check</b> — CRITICAL</summary>

**Check ID:** `root.uid`  
**Risk:** **CRITICAL**  
**Registry definition:** `RootChecksKt.java:308`

#### Detection method and meaning

The application process should run with its own UID; Uid=0 means the entire app is started as root

#### Solution

Reinstall and launch the app as a normal Android application. A UID of 0 means the process launch environment is fundamentally wrong and requires removing the root/container launcher.

</details>

<details><summary><b>Kernel Cheat Driver Traces</b> — HIGH</summary>

**Check ID:** `root.kernel_driver`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:316`

#### Detection method and meaning

Unofficial modules (cheat or hiding drivers) found in the kernel module list

#### Solution

Identify the unofficial kernel module named in the evidence, remove its userspace package and module, and restore the stock kernel if necessary.

</details>

<details><summary><b>Last SELinux domain detection</b> — MEDIUM</summary>

**Check ID:** `root.selinux_domain`  
**Risk:** **MEDIUM**  
**Registry definition:** `RootChecksKt.java:324`

#### Detection method and meaning

A process SELinux domain outside the app sandbox indicates that init or a root solution changed its execution context.

#### Solution

Launch Ashen Detect through the normal Android launcher in the main user profile. Remove privileged/container launch mechanisms that change its SELinux domain.

</details>

<details><summary><b>Fake Root application remnants</b> — MEDIUM</summary>

**Check ID:** `root.fake_root_app`  
**Risk:** **MEDIUM**  
**Registry definition:** `RootChecksKt.java:332`

#### Detection method and meaning

Kingroot and one-click root tools often leave daemons and data directories, providing reliable indicators.

#### Solution

Uninstall legacy one-click-root software and its daemons. Because these tools often modify boot/system files, a full official firmware restore is safest.

</details>

<details><summary><b>Tricky Store Detection</b> — HIGH</summary>

**Check ID:** `root.tricky_store`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:340`

#### Detection method and meaning

Tricky Store forges certificate chains to bypass key attestation and is itself strong evidence of concealment.

#### Solution

Remove Tricky Store or related attestation-spoofing modules and their configuration, restore stock boot images, and reboot. Expect related key-attestation entries to change only after the spoofing layer is gone.

</details>

<details><summary><b>Module list consistency</b> — HIGH</summary>

**Check ID:** `root.module_consistency`  
**Risk:** **HIGH**  
**Registry definition:** `RootChecksKt.java:348`

#### Detection method and meaning

Compare module directories with active mounts. Hidden directories with active modules indicate a hiding layer.

#### Solution

Disable mount-hiding modules and restore the root manager's default mount behavior. Reboot and compare active mounts with the visible module list again.

</details>

<details><summary><b>Leftover BusyBox Check</b> — MEDIUM</summary>

**Check ID:** `root.busybox`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:48`

#### Detection method and meaning

BusyBox is often installed with root solutions and is a reliable root indicator.

#### Solution

Uninstall the BusyBox package/module and remove its applets through the same tool. Restore stock firmware if applets were installed into system partitions.

</details>

<details><summary><b>SuperSU legacy files</b> — MEDIUM</summary>

**Check ID:** `root.supersu_legacy`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:56`

#### Detection method and meaning

Daemon and script remnants of the old version of SuperSU

#### Solution

Remove legacy SuperSU through its full-unroot option, then restore stock boot/system images to clear old daemon and startup files.

</details>

<details><summary><b>Shamiko Hiding Module</b> — CRITICAL</summary>

**Check ID:** `root.shammiko`  
**Risk:** **CRITICAL**  
**Registry definition:** `ExtraChecksKt.java:64`

#### Detection method and meaning

Shamiko is a Zygisk hiding module designed specifically to evade detection.

#### Solution

Disable and uninstall Shamiko, disable dependent hiding policies, and reboot. Also resolve the Zygisk and mount entries it may have influenced.

</details>

<details><summary><b>init.d startup script</b> — MEDIUM</summary>

**Check ID:** `root.initd`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:72`

#### Detection method and meaning

The script in /etc/init.d will be executed at boot, which is a traditional root persistence method.

#### Solution

Remove the named init.d script and the root component that installed init.d support. Restore stock init/boot configuration and reboot.

</details>

<details><summary><b>Hidden App List</b> — HIGH</summary>

**Check ID:** `root.hide_list`  
**Risk:** **HIGH**  
**Registry definition:** `ExtraChecksKt.java:80`

#### Detection method and meaning

Hiding modules maintain app blacklist files. Their presence indicates an active hiding layer.

#### Solution

Disable the app-hiding module and remove its blacklist/configuration through its own interface, then uninstall the module and reboot.

</details>

<details><summary><b>Root file timestamp</b> — MEDIUM</summary>

**Check ID:** `root.su_timestamp`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:88`

#### Detection method and meaning

su-related files with timestamps much later than the system build were likely added later.

#### Solution

Treat the timestamp as a clue, not proof by itself. Fully unroot and restore stock files; verify the exact path and its other root evidence before taking action.

</details>

<a id="hook"></a>

## 2. Injection &amp; Hook Frameworks (HOOK)

Injected libraries, Xposed/LSPosed, Zygisk, Frida, inline hooks, executable mappings, and instrumentation traces.

<details><summary><b>Hook library enumeration detection</b> — CRITICAL</summary>

**Check ID:** `hook.maps_lib`  
**Risk:** **CRITICAL**  
**Registry definition:** `HookChecksKt.java:32`

#### Detection method and meaning

No injection libraries should be loaded in this process. Frida, Substrate, Dobby, or similar libraries are strong evidence of injection.

#### Solution

Stop the injection or hook framework, disable its modules, and reboot the device. If the same evidence remains, check the expanded result for the library, package, process, or path still providing the injection layer. A clean result normally requires removing that framework rather than adding another concealment layer.

</details>

<details><summary><b>Inline Hook detection</b> — CRITICAL</summary>

**Check ID:** `hook.inline`  
**Risk:** **CRITICAL**  
**Registry definition:** `HookChecksKt.java:40`

#### Detection method and meaning

The key function of libc has been changed to jump to the address outside the module, which is a typical inline hook.

#### Solution

Stop the injection or hook framework, disable its modules, and reboot the device. If the same evidence remains, check the expanded result for the library, package, process, or path still providing the injection layer. A clean result normally requires removing that framework rather than adding another concealment layer.

</details>

<details><summary><b>Injection symbol detection</b> — CRITICAL</summary>

**Check ID:** `hook.symbols`  
**Risk:** **CRITICAL**  
**Registry definition:** `HookChecksKt.java:48`

#### Detection method and meaning

If Frida, Substrate, or Dobby exported symbols resolve in this process, an injection library is present.

#### Solution

Stop the injection or hook framework, disable its modules, and reboot the device. If the same evidence remains, check the expanded result for the library, package, process, or path still providing the injection layer. A clean result normally requires removing that framework rather than adding another concealment layer.

</details>

<details><summary><b>Xposed Class loading detection</b> — HIGH</summary>

**Check ID:** `hook.xposed_class`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:56`

#### Detection method and meaning

Attempts to load XposedBridge and related classes; successful loading indicates that Xposed is active.

#### Solution

Disable Xposed modules for Ashen Detect or disable the Xposed framework entirely, then reboot. Removing only the module UI may not unload injected code.

</details>

<details><summary><b>XposedBridge field detection</b> — HIGH</summary>

**Check ID:** `hook.xposed_bridge`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:64`

#### Detection method and meaning

Use reflection to check whether internal fields such as XposedBridge.sHookedMethodCallbacks are populated.

#### Solution

Disable the Xposed framework and all modules, reboot, and verify that no bridge callbacks remain loaded.

</details>

<details><summary><b>LSPosed Class loading detection</b> — HIGH</summary>

**Check ID:** `hook.lsposed_class`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:72`

#### Detection method and meaning

LSPosed loads its classes into every app process; successful class loading is evidence of injection.

#### Solution

Remove Ashen Detect from LSPosed module scopes or disable LSPosed completely, then reboot.

</details>

<details><summary><b>LSPosed data directory</b> — HIGH</summary>

**Check ID:** `hook.lsposed_dir`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:80`

#### Detection method and meaning

LSPosed's configuration and module directory are stable fingerprints

#### Solution

Uninstall LSPosed and its manager modules using the framework's documented removal procedure, then restore the stock boot image if required.

</details>

<details><summary><b>LSPosed Parasitic Mode</b> — CRITICAL</summary>

**Check ID:** `hook.lsposed_parasite`  
**Risk:** **CRITICAL**  
**Registry definition:** `HookChecksKt.java:88`

#### Detection method and meaning

Parasitic mode injects LSPosed libraries into host processes; check maps for parasitic library paths.

#### Solution

Disable LSPosed parasite/embedded injection and its host modules, reboot, and reinstall any host app that was modified to carry the framework.

</details>

<details><summary><b>Zygisk / Riru detection</b> — CRITICAL</summary>

**Check ID:** `hook.zygisk`  
**Risk:** **CRITICAL**  
**Registry definition:** `HookChecksKt.java:96`

#### Detection method and meaning

Zygisk injection leaves Zygisk-related mappings and module files in maps.

#### Solution

Disable Zygisk and every Zygisk module, reboot, and confirm that no injected mappings remain. Merely adding the app to an exclusion list may leave other checks triggered.

</details>

<details><summary><b>Zygisk module injection detection</b> — CRITICAL</summary>

**Check ID:** `hook.zygisk_module`  
**Risk:** **CRITICAL**  
**Registry definition:** `HookChecksKt.java:104`

#### Detection method and meaning

Zygisk modules are injected into app processes as .so libraries; check mappings for unknown libraries.

#### Solution

Disable the Zygisk module named in maps and reboot. If the module is unknown, disable all Zygisk modules and re-enable only trusted ones later.

</details>

<details><summary><b>Zygisk environment detection</b> — HIGH</summary>

**Check ID:** `hook.zygisk_env`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:112`

#### Detection method and meaning

Zygisk sets the ZYGISK_* environment variables and leaves flags in the process properties

#### Solution

Disable Zygisk and restart the device so its process environment is recreated without injection variables.

</details>

<details><summary><b>Zygisk thread detection</b> — HIGH</summary>

**Check ID:** `hook.zygisk_thread`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:120`

#### Detection method and meaning

Injection frameworks create dedicated threads; thread names are reliable indicators.

#### Solution

Disable Zygisk modules and reboot; thread names created inside an existing process cannot be reliably cleared without restarting that process.

</details>

<details><summary><b>Zygisk process detection</b> — HIGH</summary>

**Check ID:** `hook.zygisk_process`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:128`

#### Detection method and meaning

Zygisk forks injection processes; scan the process table for remnants.

#### Solution

Stop the Zygisk provider and associated root framework, then reboot and inspect any remaining process named in the result.

</details>

<details><summary><b>Zygisk Namespace detection</b> — HIGH</summary>

**Check ID:** `hook.zygisk_ns`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:136`

#### Detection method and meaning

Zygisk injects through a separate mount namespace; check namespace markers and mount differences.

#### Solution

Disable Zygisk namespace and mount-hiding features, remove the associated modules, and reboot to recreate clean app namespaces.

</details>

<details><summary><b>ShadowHook detection</b> — HIGH</summary>

**Check ID:** `hook.shadowhook`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:144`

#### Detection method and meaning

ShadowHook symbols and library names are clear indicators.

#### Solution

Remove the module or app using ShadowHook and restart the affected process. Disable all injection modules if the owner is unclear.

</details>

<details><summary><b>Dobby / SandHook detection</b> — HIGH</summary>

**Check ID:** `hook.dobby`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:152`

#### Detection method and meaning

Dobby and SandHook are common open source inline hook frameworks

#### Solution

Disable the hook module using Dobby or SandHook and restart the app. If it is injected system-wide, uninstall that framework and reboot.

</details>

<details><summary><b>Substrate detection</b> — HIGH</summary>

**Check ID:** `hook.substrate`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:160`

#### Detection method and meaning

Legacy Cydia Substrate injection indicators

#### Solution

Uninstall Cydia Substrate and its extensions, then reboot and restore modified system components if present.

</details>

<details><summary><b>Linker symbol detection</b> — MEDIUM</summary>

**Check ID:** `hook.linker`  
**Risk:** **MEDIUM**  
**Registry definition:** `HookChecksKt.java:168`

#### Detection method and meaning

Replacing dlopen/dlsym disrupts dynamic linker behavior; check the linker's own exports for anomalies.

#### Solution

Remove linker-hooking/injection modules and reboot. Persistent linker changes may require restoring stock runtime or boot components.

</details>

<details><summary><b>ClassLoader chain detection</b> — MEDIUM</summary>

**Check ID:** `hook.classloader`  
**Risk:** **MEDIUM**  
**Registry definition:** `HookChecksKt.java:176`

#### Detection method and meaning

Injection frameworks insert their own DEX into the ClassLoader chain; check parent loaders for anomalies.

#### Solution

Disable modules that inject DEX into app class loaders and restart the app. Reinstall Ashen Detect if its own installation was modified.

</details>

<details><summary><b>Dynamic proxy class detection</b> — MEDIUM</summary>

**Check ID:** `hook.proxy`  
**Risk:** **MEDIUM**  
**Registry definition:** `HookChecksKt.java:184`

#### Detection method and meaning

Java-layer hooks often wrap system services in dynamic proxies; check for injected proxy classes.

#### Solution

Disable Java hook/service-proxy modules and reboot. Check the expanded stack or class name to identify the owning framework.

</details>

<details><summary><b>Stack Trace Detection</b> — MEDIUM</summary>

**Check ID:** `hook.stack`  
**Risk:** **MEDIUM**  
**Registry definition:** `HookChecksKt.java:192`

#### Detection method and meaning

Hooks alter call stacks; check for injection-framework frames.

#### Solution

Disable the hook framework identified by stack frames and restart the app. If frames remain, another injected module is still active.

</details>

<details><summary><b>Stack Trace enhanced detection</b> — MEDIUM</summary>

**Check ID:** `hook.stack_enhanced`  
**Risk:** **MEDIUM**  
**Registry definition:** `HookChecksKt.java:200`

#### Detection method and meaning

Compare Java and native stack depths. An artificially truncated Java stack is a common sign of hidden hooks.

#### Solution

Remove stack-hiding and hook modules, reboot, and rescan. Repeat on an unmodified system before treating a truncated stack as conclusive.

</details>

<details><summary><b>EGL drawing layer injection detection</b> — HIGH</summary>

**Check ID:** `hook.egl`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:208`

#### Detection method and meaning

Cheat tools often replace EGL/GLES libraries to capture frames; check rendering-library paths.

#### Solution

Remove rendering interception, graphics cheats, screen-capture injection, and modified EGL/GLES libraries. Restore stock graphics drivers and reboot.

</details>

<details><summary><b>Vendor private framework detection</b> — MEDIUM</summary>

**Check ID:** `hook.vendor_framework`  
**Risk:** **MEDIUM**  
**Registry definition:** `HookChecksKt.java:216`

#### Detection method and meaning

Some game cheats use vendor-private injection channels; check for unknown private framework libraries.

#### Solution

Identify the private framework library in the evidence and remove its owning injection/cheat component. Restore vendor partitions if they were modified.

</details>

<details><summary><b>Current process memory injection detection</b> — CRITICAL</summary>

**Check ID:** `hook.mem_inject`  
**Risk:** **CRITICAL**  
**Registry definition:** `HookChecksKt.java:224`

#### Detection method and meaning

Executable segments loaded from non-module paths indicate code written directly into the process.

#### Solution

Stop all instrumentation and injected modules, then reboot. Executable code from nonstandard paths means code is already loaded in the process and requires a fresh process.

</details>

<details><summary><b>Anonymous Executable Code Check</b> — HIGH</summary>

**Check ID:** `hook.maps_anon`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:232`

#### Detection method and meaning

An unusually high number of anonymous executable mappings usually indicates code injection or JIT hooking.

#### Solution

Disable JIT-hook and injection frameworks and restart the app. Compare against a clean boot because ART and vendor drivers can create legitimate executable mappings.

</details>

<details><summary><b>Maps RWX segment detection</b> — HIGH</summary>

**Check ID:** `hook.maps_rwx`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:240`

#### Detection method and meaning

Writable and executable mappings are typical injection characteristics; normal RWX segments of ART/GPU drivers excluded

#### Solution

Remove injection modules and restart the app. Interpret this with the named mapping because some ART/GPU regions may be legitimate.

</details>

<details><summary><b>JIT segment anomaly detection</b> — MEDIUM</summary>

**Check ID:** `hook.jit`  
**Risk:** **MEDIUM**  
**Registry definition:** `HookChecksKt.java:248`

#### Detection method and meaning

The JIT cache segment is replaced or the size is abnormally enlarged. It may be a JIT Hook.

#### Solution

Disable JIT hooking/instrumentation modules and restart the runtime by rebooting. Restore modified ART runtime components if installed.

</details>

<details><summary><b>In-Memory DEX Check</b> — HIGH</summary>

**Check ID:** `hook.inmemory_dex`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:256`

#### Detection method and meaning

Loading DEX directly from memory with InMemoryDexClassLoader is a key fileless injection technique.

#### Solution

Disable fileless DEX-loading modules and restart the app. Uninstall the module responsible if the payload returns after reboot.

</details>

<details><summary><b>Deleted mapping detection</b> — HIGH</summary>

**Check ID:** `hook.deleted_map`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:264`

#### Detection method and meaning

The file is deleted but still mapped in memory, which is a classic method of hiding the payload.

#### Solution

Identify the deleted mapped payload in the evidence, stop its owning process/module, and reboot. Do not assume every deleted mapping is malicious without the path/context.

</details>

<details><summary><b>OAT / ODEX Artifact Check</b> — MEDIUM</summary>

**Check ID:** `hook.odex`  
**Risk:** **MEDIUM**  
**Registry definition:** `HookChecksKt.java:272`

#### Detection method and meaning

Custom compiler artifacts in the odex directory indicate system-level hooking.

#### Solution

Remove custom OAT/ODEX compiler modifications and restore the original runtime or system image, then reboot.

</details>

<details><summary><b>Native Bridge detection</b> — HIGH</summary>

**Check ID:** `hook.nativebridge`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:280`

#### Detection method and meaning

A replaced Native Bridge can enable injection into the translation layer (common in emulators/compatibility layers).

#### Solution

Run on the device's native architecture without a modified translation layer. Restore the original native-bridge or emulator components.

</details>

<details><summary><b>Frida file detection</b> — CRITICAL</summary>

**Check ID:** `hook.frida_file`  
**Risk:** **CRITICAL**  
**Registry definition:** `HookChecksKt.java:288`

#### Detection method and meaning

Common frida-server/Gadget file locations

#### Solution

Stop frida-server/Gadget and remove the Frida deployment identified in the evidence. Restart the app or reboot so loaded agents are also released.

</details>

<details><summary><b>Frida process detection</b> — CRITICAL</summary>

**Check ID:** `hook.frida_process`  
**Risk:** **CRITICAL**  
**Registry definition:** `HookChecksKt.java:296`

#### Detection method and meaning

frida-server often resides as a process

#### Solution

Stop frida-server and any associated instrumentation session, then reboot. Also remove its startup script or package if it restarts automatically.

</details>

<details><summary><b>Frida Default Port Probe</b> — HIGH</summary>

**Check ID:** `hook.frida_port`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:304`

#### Detection method and meaning

frida-server listens on ports 27042/27043 by default. A reachable local port is evidence that it is running.

#### Solution

Stop the process listening on Frida ports 27042/27043 and disable its autostart configuration. Confirm that no legitimate service you need uses those ports.

</details>

<details><summary><b>Frida thread detection</b> — HIGH</summary>

**Check ID:** `hook.frida_thread`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:312`

#### Detection method and meaning

frida-agent will create gum-js-loop and other threads in the target process

#### Solution

Close the Frida session and restart Ashen Detect. Reboot if agent threads remain in the process.

</details>

<details><summary><b>Signal Handler Check</b> — MEDIUM</summary>

**Check ID:** `hook.signal`  
**Risk:** **MEDIUM**  
**Registry definition:** `HookChecksKt.java:320`

#### Detection method and meaning

Anti-debugging and injection tools often register SIGSEGV/SIGTRAP handlers to intercept faults.

#### Solution

Close debuggers and anti-debug/instrumentation frameworks and restart the app. Compare with a clean process because runtimes may install legitimate signal handlers.

</details>

<details><summary><b>LD_PRELOAD environment injection</b> — HIGH</summary>

**Check ID:** `hook.ld_preload`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:328`

#### Detection method and meaning

When LD_PRELOAD points to a non-system library, it represents injection at load time

#### Solution

Remove the process launcher or framework setting `LD_PRELOAD`, then start Ashen Detect normally from Android. A reboot is recommended for system-wide injection.

</details>

<details><summary><b>Hidden Path Visibility</b> — HIGH</summary>

**Check ID:** `hook.path_visibility`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:336`

#### Detection method and meaning

A module path present in maps but inaccessible in the filesystem indicates a path-hiding layer.

#### Solution

Disable path-hiding modules and mount interception, then reboot. Resolve the related mount and module-consistency entries at the same time.

</details>

<details><summary><b>Hook framework package name</b> — HIGH</summary>

**Check ID:** `hook.framework_pkg`  
**Risk:** **HIGH**  
**Registry definition:** `HookChecksKt.java:344`

#### Detection method and meaning

Xposed / LSPosed / Frida related packages appear in installed applications

#### Solution

Uninstall the Xposed, LSPosed, Frida, or injection-framework package named in the evidence and disable its runtime before rebooting.

</details>

<details><summary><b>Frida Gadget configuration</b> — CRITICAL</summary>

**Check ID:** `hook.gadget_config`  
**Risk:** **CRITICAL**  
**Registry definition:** `ExtraChecksKt.java:96`

#### Detection method and meaning

The existence of the gadget configuration file (frida-gadget.config / libgadget.config) means that the injection has been deployed

#### Solution

Remove the injected Gadget library and its configuration from the app or injection package, then reinstall a clean APK. Reboot if the gadget was injected system-wide.

</details>

<details><summary><b>memfd name characteristics</b> — HIGH</summary>

**Check ID:** `hook.memfd_name`  
**Risk:** **HIGH**  
**Registry definition:** `ExtraChecksKt.java:104`

#### Detection method and meaning

Injection payloads often use memfd to create anonymous files whose names retain identifiers such as frida or payload.

#### Solution

Stop the instrumentation payload named in the memfd evidence and restart the app. Remove its owning module if it returns after reboot.

</details>

<details><summary><b>Non-system path library loading</b> — HIGH</summary>

**Check ID:** `hook.foreign_lib`  
**Risk:** **HIGH**  
**Registry definition:** `ExtraChecksKt.java:112`

#### Detection method and meaning

.so libraries loaded from /data or /sdcard are unofficial and represent potential injection vectors.

#### Solution

Disable the component loading unofficial `.so` files from `/data` or `/sdcard`, restart the app, and remove that component if it is not intentionally installed.

</details>

<details><summary><b>Hook Chain Check</b> — HIGH</summary>

**Check ID:** `hook.chain`  
**Risk:** **HIGH**  
**Registry definition:** `ExtraChecksKt.java:120`

#### Detection method and meaning

Multiple jumps through the same function (nested hooks) indicate an intermediate monitoring layer.

#### Solution

Remove nested hook frameworks and instrumentation modules, then reboot. Re-enable tools only after establishing a clean baseline.

</details>

<details><summary><b>Leftover Injection Framework Packages</b> — MEDIUM</summary>

**Check ID:** `hook.package_seen`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:128`

#### Detection method and meaning

Data directories left after uninstallation reveal previously installed injection frameworks.

#### Solution

Uninstall residual injection-framework packages and remove only their confirmed leftover data after backing up anything needed.

</details>

<a id="kernel"></a>

## 3. Kernel &amp; System Integrity (KERNEL)

SELinux, verified boot, kernel build integrity, partitions, device mappings, sandboxes, and system modification.

<details><summary><b>SELinux state detection</b> — CRITICAL</summary>

**Check ID:** `kernel.selinux_status`  
**Risk:** **CRITICAL**  
**Registry definition:** `KernelChecksKt.java:30`

#### Detection method and meaning

Disabling SELinux (enforce=0) defeats a critical system-integrity defense.

#### Solution

Set SELinux back to Enforcing using the device's supported configuration and restore the stock boot/kernel if it starts permissive. A permanent permissive state usually requires fixing the boot image or ROM.

</details>

<details><summary><b>SELinux policy detection</b> — HIGH</summary>

**Check ID:** `kernel.selinux_policy`  
**Risk:** **HIGH**  
**Registry definition:** `KernelChecksKt.java:38`

#### Detection method and meaning

A readable, loadable policy file indicates that the policy area is not fully hidden; also check the policy version.

#### Solution

Restore the official sepolicy and stock boot/vendor partitions. Remove modules that patch or replace SELinux policy.

</details>

<details><summary><b>SELinux context detection</b> — HIGH</summary>

**Check ID:** `kernel.selinux_context`  
**Risk:** **HIGH**  
**Registry definition:** `KernelChecksKt.java:46`

#### Detection method and meaning

Modified SELinux labels on critical paths are typical signs of hiding modules.

#### Solution

Restore default SELinux labels using the stock ROM's supported repair/reflash process. Avoid recursively changing labels without knowing the owning modification.

</details>

<details><summary><b>Property area context detection</b> — MEDIUM</summary>

**Check ID:** `kernel.prop_context`  
**Risk:** **MEDIUM**  
**Registry definition:** `KernelChecksKt.java:54`

#### Detection method and meaning

Changed SELinux types on property-area files can alter property visibility and indicate concealment.

#### Solution

Remove property-hiding and context-changing modules and restore the stock property-area configuration, then reboot.

</details>

<details><summary><b>Seccomp status detection</b> — MEDIUM</summary>

**Check ID:** `kernel.seccomp`  
**Risk:** **MEDIUM**  
**Registry definition:** `KernelChecksKt.java:62`

#### Detection method and meaning

The application process should be in seccomp filter mode; a status of 0 indicates that the sandbox is weakened

#### Solution

Launch the app normally without a privileged container or modified runtime. Restore stock Android runtime/zypote configuration if seccomp remains disabled.

</details>

<details><summary><b>Netlink query strategy detection</b> — LOW</summary>

**Check ID:** `kernel.netlink`  
**Risk:** **LOW**  
**Registry definition:** `KernelChecksKt.java:70`

#### Detection method and meaning

Some hiding tools intercept netlink queries to conceal process information; check for behavioral differences.

#### Solution

Remove process-information hiding and netlink interception modules, reboot, and repeat the check. Treat inconsistent one-off results as unstable evidence.

</details>

<details><summary><b>Core platform API policy detection</b> — MEDIUM</summary>

**Check ID:** `kernel.core_api`  
**Risk:** **MEDIUM**  
**Registry definition:** `KernelChecksKt.java:78`

#### Detection method and meaning

Check whether hidden API restrictions have been globally disabled; some ROMs relax this policy.

#### Solution

Restore the default hidden-API policy and disable modules that globally disable those restrictions. Reboot after changing the owning module.

</details>

<details><summary><b>Kernel build feature detection</b> — MEDIUM</summary>

**Check ID:** `kernel.build_feature`  
**Risk:** **MEDIUM**  
**Registry definition:** `KernelChecksKt.java:86`

#### Detection method and meaning

Custom-built kernels leave unofficial build markers such as usernames, hostnames, and -dirty suffixes.

#### Solution

Install the official kernel for the device. Custom compiler usernames, hostnames, or `-dirty` suffixes require replacing the kernel, not editing app-visible text.

</details>

<details><summary><b>System build integrity check</b> — CRITICAL</summary>

**Check ID:** `kernel.build_integrity`  
**Risk:** **CRITICAL**  
**Registry definition:** `KernelChecksKt.java:94`

#### Detection method and meaning

ro.build.tags other than release-keys or ro.build.type other than user indicates a repackaged system.

#### Solution

Install an official production `user` build with `release-keys` for the exact model. Engineering/userdebug/test-key builds require the correct stock firmware.

</details>

<details><summary><b>Build fingerprint integrity detection</b> — HIGH</summary>

**Check ID:** `kernel.fingerprint_integrity`  
**Risk:** **HIGH**  
**Registry definition:** `KernelChecksKt.java:102`

#### Detection method and meaning

The fingerprint format must comply with the brand/product/device:version/id/incremental:type/tags specification

#### Solution

Remove fingerprint spoofing and restore the official build fingerprint through stock firmware. All brand/product/device fields must come from the same ROM.

</details>

<details><summary><b>AVB version detection</b> — HIGH</summary>

**Check ID:** `kernel.avb`  
**Risk:** **HIGH**  
**Registry definition:** `KernelChecksKt.java:110`

#### Detection method and meaning

Android Verified Boot metadata is missing or overwritten, indicating that the boot image has been modified

#### Solution

Restore official boot and vbmeta images with AVB metadata intact. Do not flash a mismatched vbmeta or disable verification on a modified system and then lock the bootloader.

</details>

<details><summary><b>dm-verity status detection</b> — HIGH</summary>

**Check ID:** `kernel.verity`  
**Risk:** **HIGH**  
**Registry definition:** `KernelChecksKt.java:118`

#### Detection method and meaning

Disabled dm-verity allows system partitions to be modified without detection.

#### Solution

Restore stock system/vendor partitions and the original dm-verity configuration through official firmware. Re-enable verified boot only after all partitions are stock.

</details>

<details><summary><b>Device mapping detection</b> — HIGH</summary>

**Check ID:** `kernel.dm_devices`  
**Risk:** **HIGH**  
**Registry definition:** `KernelChecksKt.java:126`

#### Detection method and meaning

System partitions should map to standard devices such as dm-0/dm-1; loop or unknown devices indicate repackaging.

#### Solution

Remove loop-device or custom partition mappings and restore the stock partition layout and boot images. Compare against another stock unit of the same model if needed.

</details>

<details><summary><b>Partition fingerprint consistency detection</b> — MEDIUM</summary>

**Check ID:** `kernel.partition_fingerprint`  
**Risk:** **MEDIUM**  
**Registry definition:** `KernelChecksKt.java:134`

#### Detection method and meaning

Conflicting brand or model fields in partition build.prop files indicate that a partition was replaced independently.

#### Solution

Install matching official system, vendor, product, and ODM partitions from one firmware package for the exact model; avoid mixing builds or regions.

</details>

<details><summary><b>System Partition Overlay Check</b> — HIGH</summary>

**Check ID:** `kernel.overlay_system`  
**Risk:** **HIGH**  
**Registry definition:** `KernelChecksKt.java:142`

#### Detection method and meaning

An overlay on the system partition replaces system files without modifying the underlying partition.

#### Solution

Disable system-overlay modules and restore stock mount behavior. Reboot and verify that the underlying system partition is visible normally.

</details>

<details><summary><b>Cgroup consistency check</b> — LOW</summary>

**Check ID:** `kernel.cgroup`  
**Risk:** **LOW**  
**Registry definition:** `KernelChecksKt.java:150`

#### Detection method and meaning

The process cgroup should match its app group; a mismatch indicates privilege escalation or containerization.

#### Solution

Run the app in the normal main Android user without containers or privileged launchers. Restore modified cgroup/runtime configuration if present.

</details>

<details><summary><b>Mounted device consistency detection</b> — MEDIUM</summary>

**Check ID:** `kernel.mount_dev`  
**Risk:** **MEDIUM**  
**Registry definition:** `KernelChecksKt.java:158`

#### Detection method and meaning

Compare device numbers in mounts and mountinfo; mismatches indicate modification by an intermediate layer.

#### Solution

Disable mount/device interception and restore stock mounts. Persistent device-number mismatches on a stock ROM should be captured as model-specific evidence.

</details>

<details><summary><b>hidepid mount parameter detection</b> — LOW</summary>

**Check ID:** `kernel.hidepid`  
**Risk:** **LOW**  
**Registry definition:** `KernelChecksKt.java:166`

#### Detection method and meaning

hidepid=0 will make /proc visible to other processes, which is a privacy-weakening configuration.

#### Solution

Restore the ROM's default `/proc` mount options and remove privacy/mount modules that changed `hidepid`. Reboot before rescanning.

</details>

<details><summary><b>ptrace limit detection</b> — MEDIUM</summary>

**Check ID:** `kernel.ptrace_scope`  
**Risk:** **MEDIUM**  
**Registry definition:** `KernelChecksKt.java:174`

#### Detection method and meaning

With yama ptrace_scope=0, any process can attach to this process, facilitating injection.

#### Solution

Restore the stock kernel's Yama/ptrace policy and remove debugging or kernel modules that relaxed it. Reboot after restoring the configuration.

</details>

<details><summary><b>Kernel Taint Flag Check</b> — MEDIUM</summary>

**Check ID:** `kernel.taint`  
**Risk:** **MEDIUM**  
**Registry definition:** `KernelChecksKt.java:182`

#### Detection method and meaning

A kernel taint flag indicates that an unofficial module was loaded or a kernel error occurred.

#### Solution

Identify the unofficial module or kernel error causing the taint, remove that module, and use the stock kernel. Some hardware/driver faults can also set taint flags.

</details>

<details><summary><b>Ramdisk integrity check</b> — HIGH</summary>

**Check ID:** `kernel.ramdisk`  
**Risk:** **HIGH**  
**Registry definition:** `KernelChecksKt.java:190`

#### Detection method and meaning

Injected init scripts are a common persistence mechanism for root solutions.

#### Solution

Restore the official ramdisk/boot/init_boot image and remove injected init scripts. Reboot after restoring the image.

</details>

<details><summary><b>Recovery mode traces</b> — LOW</summary>

**Check ID:** `kernel.recovery`  
**Risk:** **LOW**  
**Registry definition:** `KernelChecksKt.java:198`

#### Detection method and meaning

Custom recovery will leave command files and backup directories

#### Solution

Boot into the normal system and remove custom-recovery modifications if a stock environment is required. Recovery command/backup traces may require cleanup through the recovery tool that created them.

</details>

<details><summary><b>OTA status detection</b> — LOW</summary>

**Check ID:** `kernel.ota`  
**Risk:** **LOW**  
**Registry definition:** `KernelChecksKt.java:206`

#### Detection method and meaning

Disabled OTA updates or replaced incremental packages are common on modified systems.

#### Solution

Install the current official OTA or full ROM package and restore the stock update configuration. Disabled OTA itself is not proof of malicious modification.

</details>

<details><summary><b>Low memory configuration detection</b> — INFO</summary>

**Check ID:** `kernel.lowmemory`  
**Risk:** **INFO**  
**Registry definition:** `KernelChecksKt.java:214`

#### Detection method and meaning

Modified lmkd or memory parameters affect process lifetimes and indicate environment changes.

#### Solution

This is informational. Restore default lmkd/memory settings if a tuning module changed them; otherwise no security remediation is required.

</details>

<details><summary><b>Kernel command line detection</b> — HIGH</summary>

**Check ID:** `kernel.cmdline`  
**Risk:** **HIGH**  
**Registry definition:** `ExtraChecksKt.java:136`

#### Detection method and meaning

androidboot parameters in cmdline reflect the actual boot state; property spoofing cannot alter these values.

#### Solution

Restore the official boot/vendor_boot images so the kernel command line matches the device boot chain. Properties alone cannot correct contradictory cmdline evidence.

</details>

<details><summary><b>cmdline and Property Cross-Check</b> — HIGH</summary>

**Check ID:** `kernel.cmdline_cross`  
**Risk:** **HIGH**  
**Registry definition:** `ExtraChecksKt.java:144`

#### Detection method and meaning

cmdline and ro.boot.* properties are inconsistent, indicating that the properties have been changed by resetprop

#### Solution

Remove resetprop/boot-property spoofing and restore stock boot/vendor_boot images. Resolve cmdline and `ro.boot.*` together.

</details>

<details><summary><b>debugfs mount detection</b> — MEDIUM</summary>

**Check ID:** `kernel.debugfs`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:152`

#### Detection method and meaning

debugfs provides a kernel debugging interface and can read the internal state of the kernel when mounted.

#### Solution

Disable debugfs mounting and the debugging/root module that enabled it, then reboot and restore stock mount configuration.

</details>

<details><summary><b>Device Tree Overlay Check</b> — MEDIUM</summary>

**Check ID:** `kernel.dtbo`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:160`

#### Detection method and meaning

A modified dtbo partition can affect hardware detection and is common in ported ROMs.

#### Solution

Flash the exact official dtbo image for the model and remove device-tree overlay modifications.

</details>

<details><summary><b>Kernel version matches system</b> — MEDIUM</summary>

**Check ID:** `kernel.kernel_sdk`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:168`

#### Detection method and meaning

A very old kernel paired with a recent Android version is a typical sign of a cloud phone using a shared kernel.

#### Solution

Use the official kernel and firmware combination intended for the device. A shared or very old kernel is common in virtual/custom environments.

</details>

<details><summary><b>sysfs writable detection</b> — MEDIUM</summary>

**Check ID:** `kernel.sysfs_write`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:176`

#### Detection method and meaning

Apps should not have write access to sysfs; write access indicates relaxed permissions.

#### Solution

Restore default sysfs permissions and remove the root/kernel module that relaxed them. Reboot after restoring the stock kernel/sepolicy.

</details>

<details><summary><b>init.rc tamper detection</b> — HIGH</summary>

**Check ID:** `kernel.init_rc_tamper`  
**Risk:** **HIGH**  
**Registry definition:** `ExtraChecksKt.java:184`

#### Detection method and meaning

Init.rc appended with custom services is the classic way to persist root

#### Solution

Remove custom init services and restore the official init.rc/boot ramdisk. Reboot after the stock image is installed.

</details>

<details><summary><b>vendor_boot parameter detection</b> — MEDIUM</summary>

**Check ID:** `kernel.vendor_boot`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:192`

#### Detection method and meaning

Modified parameters in vendor_boot will affect the kernel loading behavior

#### Solution

Flash the official vendor_boot image and remove any modified boot parameters or modules that alter it.

</details>

<a id="debug"></a>

## 4. Debugging &amp; Runtime (DEBUG)

Debuggers, ADB, JDWP, ptrace, breakpoints, profilers, diagnostic properties, and debugging tools.

<details><summary><b>Debugger Attachment Check</b> — CRITICAL</summary>

**Check ID:** `debug.debugger`  
**Risk:** **CRITICAL**  
**Registry definition:** `DebugChecksKt.java:33`

#### Detection method and meaning

Risk-control systems may reject a process being debugged. Close the debugger and restart the app.

#### Solution

Detach Android Studio, JDWP, GDB/LLDB, Frida, and other debuggers, then force-stop and reopen the app.

</details>

<details><summary><b>Debugger Wait State</b> — HIGH</summary>

**Check ID:** `debug.waiting`  
**Risk:** **HIGH**  
**Registry definition:** `DebugChecksKt.java:41`

#### Detection method and meaning

waitingForDebugger=true means the process was suspended at startup to wait for a debugger.

#### Solution

Disable **Wait for debugger** for Ashen Detect in Developer options and clear any debug-app selection, then restart the app.

</details>

<details><summary><b>TracerPid detection</b> — CRITICAL</summary>

**Check ID:** `debug.tracer`  
**Risk:** **CRITICAL**  
**Registry definition:** `DebugChecksKt.java:49`

#### Detection method and meaning

A nonzero TracerPid indicates that another process is tracing this process with ptrace (injection/debugging).

#### Solution

Stop the process shown by `TracerPid`, detach ptrace/strace/debuggers, and restart Ashen Detect. Reboot if the tracer cannot be identified.

</details>

<details><summary><b>JDWP Debugging Status</b> — HIGH</summary>

**Check ID:** `debug.jdwp`  
**Risk:** **HIGH**  
**Registry definition:** `DebugChecksKt.java:57`

#### Detection method and meaning

JDWP is the Java-layer debugging protocol; JDWP-related threads indicate an active debugging session.

#### Solution

Disable USB/network debugging and disconnect Android Studio, then restart the app to remove JDWP threads.

</details>

<details><summary><b>JDWP Socket Listener</b> — HIGH</summary>

**Check ID:** `debug.jdwp_port`  
**Risk:** **HIGH**  
**Registry definition:** `DebugChecksKt.java:65`

#### Detection method and meaning

JDWP listens on a local socket, allowing other processes to connect and debug the app.

#### Solution

Turn off USB debugging and network debugging, disconnect debug hosts, and reboot if the JDWP socket remains.

</details>

<details><summary><b>Anti-debugging behavior detection</b> — MEDIUM</summary>

**Check ID:** `debug.anti_debug`  
**Risk:** **MEDIUM**  
**Registry definition:** `DebugChecksKt.java:73`

#### Detection method and meaning

A self-attach ptrace call should fail with EPERM; success indicates that the sandbox permits debugging.

#### Solution

Remove modified runtime/seccomp/debugging configurations and launch the app normally. Restore stock firmware if ordinary app sandbox restrictions have been relaxed.

</details>

<details><summary><b>Hardware breakpoint detection</b> — HIGH</summary>

**Check ID:** `debug.hw_breakpoint`  
**Risk:** **HIGH**  
**Registry definition:** `DebugChecksKt.java:81`

#### Detection method and meaning

Occupied ARM64 hardware breakpoint registers indicate that a debugger has set breakpoints.

#### Solution

Detach the debugger and clear its hardware breakpoints, then restart the app. Reboot to clear stale breakpoint state if necessary.

</details>

<details><summary><b>Developer options detection</b> — MEDIUM</summary>

**Check ID:** `debug.dev_options`  
**Risk:** **MEDIUM**  
**Registry definition:** `DebugChecksKt.java:89`

#### Detection method and meaning

Developer options are not a security issue by themselves, but may indicate device modification.

#### Solution

Disable Developer options if you do not use them. This is only a configuration indicator and is not itself a security compromise.

</details>

<details><summary><b>ADB debugging status</b> — HIGH</summary>

**Check ID:** `debug.adb`  
**Risk:** **HIGH**  
**Registry definition:** `DebugChecksKt.java:97`

#### Detection method and meaning

When ADB is enabled, authorized hosts can debug apps; USB debugging is a high-risk configuration.

#### Solution

In Developer options, turn off **USB debugging**. Revoke previously authorized computers if they are no longer trusted, then reconnect and rescan.

</details>

<details><summary><b>Network ADB detection</b> — HIGH</summary>

**Check ID:** `debug.adb_tcp`  
**Risk:** **HIGH**  
**Registry definition:** `DebugChecksKt.java:105`

#### Detection method and meaning

An open port 5555 indicates that ADB over network is enabled and may allow remote control.

#### Solution

Turn off **Network debugging**/`adb tcpip` and USB debugging, then reconnect Wi-Fi or reboot to close port 5555.

</details>

<details><summary><b>Log buffer property detection</b> — LOW</summary>

**Check ID:** `debug.log_buffer`  
**Risk:** **LOW**  
**Registry definition:** `DebugChecksKt.java:113`

#### Detection method and meaning

The log buffer is increased or logd is replaced to facilitate capturing sensitive logs

#### Solution

Restore the default logger buffer sizes in Developer options and remove logging/logd modules. Reboot after restoring the default configuration.

</details>

<details><summary><b>Debug / Overlay detection</b> — MEDIUM</summary>

**Check ID:** `debug.overlay`  
**Risk:** **MEDIUM**  
**Registry definition:** `DebugChecksKt.java:121`

#### Detection method and meaning

Enabled debugging overlays, such as GPU overdraw or layout bounds, indicate an active development setup.

#### Solution

Turn off **Show layout bounds**, **Profile GPU rendering**, **Debug GPU overdraw**, and similar visual debugging options in Developer options.

</details>

<details><summary><b>App Debuggable Flag</b> — HIGH</summary>

**Check ID:** `debug.app_flag`  
**Risk:** **HIGH**  
**Registry definition:** `DebugChecksKt.java:129`

#### Detection method and meaning

If this app is marked debuggable, a debugger can attach to it.

#### Solution

Install a production release APK rather than a debug build. Reinstall the original or the provided release-mode English build; do not modify the manifest merely to hide this state.

</details>

<details><summary><b>Profiler thread detection</b> — MEDIUM</summary>

**Check ID:** `debug.profiler`  
**Risk:** **MEDIUM**  
**Registry definition:** `DebugChecksKt.java:137`

#### Detection method and meaning

Profilers create sampling threads, which are indicators of a debugging session.

#### Solution

Stop Android Studio/profilers and sampling tools, then restart the app. Reboot if profiler threads remain.

</details>

<details><summary><b>Heap dump traces</b> — MEDIUM</summary>

**Check ID:** `debug.heap_dump`  
**Risk:** **MEDIUM**  
**Registry definition:** `DebugChecksKt.java:145`

#### Detection method and meaning

Heap dumps expose the process's entire memory and are often used for reverse engineering.

#### Solution

Remove old heap-dump files after backing up anything needed and stop active profiling. Delete only dumps you recognize.

</details>

<details><summary><b>GDB/LLDB process detection</b> — CRITICAL</summary>

**Check ID:** `debug.gdb`  
**Risk:** **CRITICAL**  
**Registry definition:** `DebugChecksKt.java:153`

#### Detection method and meaning

Resident debugger processes indicate an active debugging environment.

#### Solution

Stop GDB/LLDB servers and their startup scripts, disconnect debugging hosts, and reboot.

</details>

<details><summary><b>Strace detection</b> — HIGH</summary>

**Check ID:** `debug.strace`  
**Risk:** **HIGH**  
**Registry definition:** `DebugChecksKt.java:161`

#### Detection method and meaning

strace will ptrace the target process and read all system calls

#### Solution

Stop strace and any tracing script attached to the app, then restart Ashen Detect.

</details>

<details><summary><b>Leftover Debug Properties</b> — MEDIUM</summary>

**Check ID:** `debug.debug_prop`  
**Risk:** **MEDIUM**  
**Registry definition:** `DebugChecksKt.java:169`

#### Detection method and meaning

Explicitly set debug.* or persist.debug.* properties are usually leftovers from debugging.

#### Solution

Remove the debugging module or boot script that sets the named `debug.*` property and restore default properties through stock configuration.

</details>

<details><summary><b>Debugging Tools Installed</b> — MEDIUM</summary>

**Check ID:** `debug.package_debug`  
**Risk:** **MEDIUM**  
**Registry definition:** `DebugChecksKt.java:177`

#### Detection method and meaning

Debugging tools such as terminals and logcat viewers increase the device's attack surface.

#### Solution

Uninstall unneeded terminals, logcat readers, and debugging tools named in the evidence. Their presence alone does not prove active debugging.

</details>

<a id="virtual"></a>

## 5. Virtualization &amp; Cloud Devices (VIRTUAL)

Emulator properties, virtual hardware, cloud-phone identifiers, rendering, sensors, storage, and container artifacts.

<details><summary><b>QEMU property detection</b> — CRITICAL</summary>

**Check ID:** `virtual.qemu_prop`  
**Risk:** **CRITICAL**  
**Registry definition:** `VirtualChecksKt.java:71`

#### Detection method and meaning

ro.kernel.qemu / ro.boot.qemu is 1, which is the standard emulator fingerprint

#### Solution

Run on physical hardware instead of QEMU/Android Emulator. If these properties exist on a physical device's stock ROM, preserve `getprop` output as false-positive evidence.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>Goldfish platform detection</b> — CRITICAL</summary>

**Check ID:** `virtual.goldfish`  
**Risk:** **CRITICAL**  
**Registry definition:** `VirtualChecksKt.java:80`

#### Detection method and meaning

Goldfish / Ranchu is the name of the AOSP emulator platform

#### Solution

Use a physical device rather than Goldfish/Ranchu, VirtualBox, Cuttlefish, or a generic x86 Android environment.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>GPU Spoofing Check</b> — HIGH</summary>

**Check ID:** `virtual.gpu_model`  
**Risk:** **HIGH**  
**Registry definition:** `VirtualChecksKt.java:89`

#### Detection method and meaning

Cloud phones often spoof GPU models; compare actual sysfs nodes with Build declarations.

#### Solution

Restore the stock GPU drivers and remove GPU/model spoofing. Compare sysfs and declared values on the exact hardware variant before assuming virtualization.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>KGSL device node detection</b> — HIGH</summary>

**Check ID:** `virtual.kgsl_dev`  
**Risk:** **HIGH**  
**Registry definition:** `VirtualChecksKt.java:98`

#### Detection method and meaning

Unexpected GPU device-node types or permissions indicate kernel-level replacement (common on cloud phones).

#### Solution

Restore the original Qualcomm GPU driver, kernel, and device-node permissions. A regular file or unusually open node suggests a replaced graphics layer.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>ASHMEM anomaly detection</b> — MEDIUM</summary>

**Check ID:** `virtual.ashmem`  
**Risk:** **MEDIUM**  
**Registry definition:** `VirtualChecksKt.java:107`

#### Detection method and meaning

The usage of ashmem/memfd is abnormally high, which is common in virtual machines and graphics forwarding layers.

#### Solution

Reboot and stop graphics-forwarding/injection tools. Compare ashmem use with a clean boot because legitimate apps and Android versions can produce different counts.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>Memory capacity detection</b> — LOW</summary>

**Check ID:** `virtual.mem_total`  
**Risk:** **LOW**  
**Registry definition:** `VirtualChecksKt.java:116`

#### Detection method and meaning

Cloud phones often use fixed memory sizes (such as 2/3/4 GB) that conflict with the declared device model.

#### Solution

No property edit is a valid fix. Verify the actual RAM variant and stock firmware; use physical hardware if the value comes from a container allocation.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>Storage capacity detection</b> — LOW</summary>

**Check ID:** `virtual.storage`  
**Risk:** **LOW**  
**Registry definition:** `VirtualChecksKt.java:125`

#### Detection method and meaning

A severe storage-capacity mismatch with the device model may indicate a container-assigned virtual disk.

#### Solution

Verify the device's real storage variant and available space. Use physical hardware rather than a virtual disk; do not spoof the capacity.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>Sensor integrity check</b> — HIGH</summary>

**Check ID:** `virtual.sensor`  
**Risk:** **HIGH**  
**Registry definition:** `VirtualChecksKt.java:134`

#### Detection method and meaning

Physical phones have multiple sensor types; cloud phones and emulators usually expose only 0–2 virtual sensors.

#### Solution

Run on a physical phone with stock sensor drivers. Emulators can expose virtual sensors, while permission restrictions or tablets can also produce unusual lists.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>Virtual input device detection</b> — MEDIUM</summary>

**Check ID:** `virtual.input`  
**Risk:** **MEDIUM**  
**Registry definition:** `VirtualChecksKt.java:143`

#### Detection method and meaning

Scripts and cloud phones often inject virtual input devices; check the input-device list for suspicious names.

#### Solution

Disconnect virtual-input, remote-control, and automation tools; remove their virtual devices; and reboot. Check that legitimate accessibility hardware is not being misclassified.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>Baseband and operator detection</b> — HIGH</summary>

**Check ID:** `virtual.telephony`  
**Risk:** **HIGH**  
**Registry definition:** `VirtualChecksKt.java:152`

#### Detection method and meaning

Missing baseband and carrier information is a typical cloud-phone or emulator indicator (except on tablets).

#### Solution

Use a physical phone with a working baseband and SIM if telephony evidence is expected. Wi-Fi-only tablets and devices without SIM service can legitimately trigger this heuristic.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>WiFi and MAC detection</b> — MEDIUM</summary>

**Check ID:** `virtual.wifi_mac`  
**Risk:** **MEDIUM**  
**Registry definition:** `VirtualChecksKt.java:161`

#### Detection method and meaning

A MAC address with a common virtual-machine prefix (08:00:27, 52:54:00, etc.) identifies a virtual network interface.

#### Solution

Use the physical Wi-Fi interface and stock drivers rather than a virtual NIC. Modern Android MAC randomization and restricted MAC access can make this result unreliable.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>CPU information consistency</b> — MEDIUM</summary>

**Check ID:** `virtual.cpuinfo`  
**Risk:** **MEDIUM**  
**Registry definition:** `VirtualChecksKt.java:170`

#### Detection method and meaning

A mismatch between cpuinfo, runtime core count, and hardware name is common in virtualized environments.

#### Solution

Restore stock CPU/kernel information and use physical hardware. Compare the CPU variant and available cores after a clean boot, accounting for big.LITTLE scheduling.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>System Uptime Check</b> — LOW</summary>

**Check ID:** `virtual.uptime`  
**Risk:** **LOW**  
**Registry definition:** `VirtualChecksKt.java:179`

#### Detection method and meaning

Uptime below one minute, or a mismatch with battery statistics, may indicate a recently restarted container.

#### Solution

Wait several minutes after boot, then rescan without restarting the container/app. A recent reboot alone is not a security issue.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>Battery status detection</b> — MEDIUM</summary>

**Check ID:** `virtual.battery`  
**Risk:** **MEDIUM**  
**Registry definition:** `VirtualChecksKt.java:188`

#### Detection method and meaning

A missing battery, fixed charge level, or zero temperature is a typical virtual-machine or cloud-phone indicator.

#### Solution

Use physical hardware with working battery drivers. Unplug the charger and test at a normal charge level; fixed values may still be normal for some devices or docking setups.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>GMS and Device Model Match</b> — MEDIUM</summary>

**Check ID:** `virtual.gms_emulator`  
**Risk:** **MEDIUM**  
**Registry definition:** `VirtualChecksKt.java:197`

#### Detection method and meaning

GMS on a niche Chinese-brand device, or a generic fingerprint, indicates a spoofed or emulated environment.

#### Solution

Use the correct GMS and firmware combination for the real device. Generic fingerprints or unofficial GMS installations should be replaced with the manufacturer's stock configuration.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>Virtual machine temporary file detection</b> — MEDIUM</summary>

**Check ID:** `virtual.temp_files`  
**Risk:** **MEDIUM**  
**Registry definition:** `VirtualChecksKt.java:206`

#### Detection method and meaning

Virtual machines and compatibility layers leave images and shared directories on external storage.

#### Solution

Remove known emulator/shared-folder artifacts after closing the virtualization software. Back up files first and do not delete unrelated external-storage directories.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>DRM/Widevine detection</b> — MEDIUM</summary>

**Check ID:** `virtual.drm`  
**Risk:** **MEDIUM**  
**Registry definition:** `VirtualChecksKt.java:215`

#### Detection method and meaning

Cloud phones usually support only Widevine L3 or none at all; physical flagship devices usually support L1.

#### Solution

Install stock firmware and original DRM provisioning on physical hardware. Widevine L3 or missing DRM can be legitimate on older/low-end devices and is not independently proof of an emulator.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>DRM uevent detection</b> — MEDIUM</summary>

**Check ID:** `virtual.drm_uevent`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:240`

#### Detection method and meaning

The DRM device uevent is missing or is a virtual driver, indicating that the graphics stack is virtualized.

#### Solution

Restore the stock graphics kernel/driver stack or use physical hardware. Compare against the exact model because DRM device exposure varies by platform.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>OpenGL version detection</b> — LOW</summary>

**Check ID:** `virtual.opengl`  
**Risk:** **LOW**  
**Registry definition:** `ExtraChecksKt.java:248`

#### Detection method and meaning

An old OpenGL ES version paired with a flagship GPU model indicates a restricted rendering layer.

#### Solution

Restore original GPU drivers and firmware. Confirm the GPU's actual supported OpenGL ES version before treating an older version as spoofing.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>Audio device detection</b> — MEDIUM</summary>

**Check ID:** `virtual.audio`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:256`

#### Detection method and meaning

A missing audio HAL or a virtual identifier in its name is common on cloud devices.

#### Solution

Restore the stock audio HAL and use physical hardware. USB/remote audio routing can temporarily change visible devices and cause false positives.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>Kernel module table detection</b> — LOW</summary>

**Check ID:** `virtual.modules_empty`  
**Risk:** **LOW**  
**Registry definition:** `ExtraChecksKt.java:264`

#### Detection method and meaning

Physical devices usually load dozens of kernel modules; an empty module table is characteristic of a container kernel.

#### Solution

Use the stock kernel on physical hardware. Many production devices have few or no loadable modules, so an empty table alone is often not conclusive.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<details><summary><b>WiFi scan result detection</b> — MEDIUM</summary>

**Check ID:** `virtual.wifi_scan`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:272`

#### Detection method and meaning

Consistently empty WiFi scan results unrelated to permissions indicate that physical wireless hardware is absent.

#### Solution

Enable Wi-Fi and location services, grant the required nearby/location permissions, and rescan in an area with networks. Empty scans can be caused by permissions, airplane mode, or Android privacy restrictions.

**False-positive note:** Physical devices can share some of these characteristics, especially tablets, devices without SIM service, and phones with restricted sensor/radio data.

</details>

<a id="env"></a>

## 6. Properties &amp; Identity Consistency (ENV)

Build fingerprints, device properties, partition identity, spoofing modules, and cross-interface consistency.

<details><summary><b>Fingerprint embedded field consistency</b> — HIGH</summary>

**Check ID:** `env.fingerprint_parts`  
**Risk:** **HIGH**  
**Registry definition:** `EnvChecksKt.java:49`

#### Detection method and meaning

The fingerprint should contain consistent brand, product, and device fields. Contradictions indicate a forged, pieced-together fingerprint.

#### Solution

Restore one consistent official fingerprint through stock firmware; do not combine brand, product, and device values from different models or ROMs.

</details>

<details><summary><b>Bootloader property detection</b> — HIGH</summary>

**Check ID:** `env.bootloader_prop`  
**Risk:** **HIGH**  
**Registry definition:** `EnvChecksKt.java:58`

#### Detection method and meaning

ro.bootloader is inconsistent with ro.boot.bootloader, indicating that one of them has been rewritten.

#### Solution

Remove property-spoofing modules and restore the stock boot image so `ro.bootloader` and `ro.boot.bootloader` agree.

</details>

<details><summary><b>Hardware platform cross-check</b> — MEDIUM</summary>

**Check ID:** `env.hardware_prop`  
**Risk:** **MEDIUM**  
**Registry definition:** `EnvChecksKt.java:67`

#### Detection method and meaning

ro.hardware differs from the actual SoC reported by /sys, indicating device model spoofing.

#### Solution

Disable model spoofing and restore official hardware/platform properties and vendor firmware matching the actual SoC.

</details>

<details><summary><b>Model Spoofing Property Check</b> — CRITICAL</summary>

**Check ID:** `env.spoof_props`  
**Risk:** **CRITICAL**  
**Registry definition:** `EnvChecksKt.java:76`

#### Detection method and meaning

pihooks, pixelprops, and spoof-related properties are direct indicators of spoofing modules.

#### Solution

Disable and remove pihooks, pixelprops, Play-Integrity, and model-spoofing modules that create these properties, then reboot.

</details>

<details><summary><b>Spoofing Module Directory Check</b> — CRITICAL</summary>

**Check ID:** `env.spoof_modules`  
**Risk:** **CRITICAL**  
**Registry definition:** `EnvChecksKt.java:85`

#### Detection method and meaning

The module directory contains spoofing modules (pihooks, pixelprops, or model-spoofing modules).

#### Solution

Remove the spoofing module named in the evidence, delete its active configuration through the module manager, and reboot.

</details>

<details><summary><b>Device serial number readability</b> — MEDIUM</summary>

**Check ID:** `env.serial`  
**Risk:** **MEDIUM**  
**Registry definition:** `EnvChecksKt.java:94`

#### Detection method and meaning

The serial number may be spoofed or unreadable; cross-check ro.serialno with ro.boot.serialno.

#### Solution

Restore original device-provisioning and stock properties. On modern Android, restricted serial access can be normal, so an unreadable serial alone is not proof of spoofing.

</details>

<details><summary><b>ABI consistency check</b> — MEDIUM</summary>

**Check ID:** `env.abi`  
**Risk:** **MEDIUM**  
**Registry definition:** `EnvChecksKt.java:103`

#### Detection method and meaning

A mismatch between supported ABIs and CPU architecture is common in emulators and instruction-translation layers.

#### Solution

Use firmware built for the device's real CPU architecture and remove instruction-translation or ABI-spoofing layers. Compare with the manufacturer's supported ABI list.

</details>

<details><summary><b>Security patch level detection</b> — MEDIUM</summary>

**Check ID:** `env.security_patch`  
**Risk:** **MEDIUM**  
**Registry definition:** `EnvChecksKt.java:112`

#### Detection method and meaning

There is a serious mismatch between the patch date and the system version, indicating that the properties have been overwritten.

#### Solution

Install a matching official Android/security update and remove patch-date spoofing. System and TEE-attested patch levels should be resolved together.

</details>

<details><summary><b>Temporary directory ownership detection</b> — MEDIUM</summary>

**Check ID:** `env.tmp_dir`  
**Risk:** **MEDIUM**  
**Registry definition:** `EnvChecksKt.java:121`

#### Detection method and meaning

Hiding schemes often put files into /data/local/tmp and disguise permissions

#### Solution

Remove hiding-module files from `/data/local/tmp` through their owner and restore the directory's normal ownership/SELinux state. Back up any needed debugging files first.

</details>

<details><summary><b>Temporary directory permission detection</b> — LOW</summary>

**Check ID:** `env.tmp_perm`  
**Risk:** **LOW**  
**Registry definition:** `EnvChecksKt.java:130`

#### Detection method and meaning

Relaxing temporary directory permissions to globally writable will bring injection risks

#### Solution

Restore `/data/local/tmp` to the ROM's normal permissions, commonly mode 771 and shell ownership, using the stock recovery/permissions procedure. Avoid making it globally writable.

</details>

<details><summary><b>build.prop file detection</b> — MEDIUM</summary>

**Check ID:** `env.prop_files`  
**Risk:** **MEDIUM**  
**Registry definition:** `EnvChecksKt.java:139`

#### Detection method and meaning

Check build.prop for appended custom lines; spoofing modules often modify it directly.

#### Solution

Reflash the matching official partitions to remove appended build.prop lines. Manual line edits can leave partition hashes and other fingerprints inconsistent.

</details>

<details><summary><b>Default properties file detection</b> — LOW</summary>

**Check ID:** `env.prop_default`  
**Risk:** **LOW**  
**Registry definition:** `EnvChecksKt.java:148`

#### Detection method and meaning

The difference between prop.default and runtime properties is too large, indicating that the properties are reset after booting.

#### Solution

Remove boot-time property reset scripts and restore the stock `prop.default` and boot configuration, then reboot.

</details>

<details><summary><b>Hostname detection</b> — LOW</summary>

**Check ID:** `env.hostname`  
**Risk:** **LOW**  
**Registry definition:** `EnvChecksKt.java:157`

#### Detection method and meaning

A localhost or cloud-phone hostname is a virtualization indicator.

#### Solution

Set the normal device hostname through stock firmware/configuration and remove cloud-device or automation provisioning. A localhost-style value alone can be harmless.

</details>

<details><summary><b>ROM custom trace detection</b> — MEDIUM</summary>

**Check ID:** `env.timezone_rom`  
**Risk:** **MEDIUM**  
**Registry definition:** `EnvChecksKt.java:166`

#### Detection method and meaning

Common properties and file traces of third-party ROM/customized systems

#### Solution

If using a custom ROM, install the official ROM for a stock result. Otherwise set the correct system time zone and review any ROM-customization module; locale/time zone alone is not a reliable violation.

</details>

<details><summary><b>GMS integrity check</b> — MEDIUM</summary>

**Check ID:** `env.gms`  
**Risk:** **MEDIUM**  
**Registry definition:** `EnvChecksKt.java:175`

#### Detection method and meaning

A modified or missing Google Services Framework is common on modified devices that bypass certification.

#### Solution

Install the correct official Google services package for the ROM or restore the stock firmware. Remove modules that modify GMS certification or hide required Google components.

</details>

<details><summary><b>Container / Cloud Device Identifier Check</b> — CRITICAL</summary>

**Check ID:** `env.container_markers`  
**Risk:** **CRITICAL**  
**Registry definition:** `EnvChecksKt.java:184`

#### Detection method and meaning

Cloud-phone brand identifiers appear in the model, hardware, or fingerprint fields.

#### Solution

Use a physical device and official firmware without cloud-phone/container profiles. If the marker belongs to the genuine manufacturer's ROM, document it as a likely signature false positive.

</details>

<details><summary><b>Build host detection</b> — MEDIUM</summary>

**Check ID:** `env.build_host`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:200`

#### Detection method and meaning

Official ROMs use consistent build hostnames; a personal hostname indicates a repackaged system.

#### Solution

Use an official production ROM. Personal build-host names usually mean a self-built or repacked system and cannot be corrected by changing the displayed hostname.

</details>

<details><summary><b>vendor partition fingerprint</b> — MEDIUM</summary>

**Check ID:** `env.vendor_fingerprint`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:208`

#### Detection method and meaning

The vendor fingerprint is inconsistent with the main fingerprint brand, indicating that the partition has been replaced separately.

#### Solution

Flash the official vendor image that matches the main system build and device brand; do not mix vendor and system releases.

</details>

<details><summary><b>odm partition fingerprint</b> — LOW</summary>

**Check ID:** `env.odm_fingerprint`  
**Risk:** **LOW**  
**Registry definition:** `ExtraChecksKt.java:216`

#### Detection method and meaning

odm partition fingerprint is abnormal, mostly seen in partition transplantation

#### Solution

Install the matching official ODM image from the same firmware package as the other partitions.

</details>

<details><summary><b>Boot Device Consistency</b> — MEDIUM</summary>

**Check ID:** `env.boot_device`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:224`

#### Detection method and meaning

ro.boot.device differs from ro.product.device, indicating device model spoofing.

#### Solution

Remove device-model spoofing and restore stock boot/product properties so `ro.boot.device` and `ro.product.device` match the real device.

</details>

<details><summary><b>Product SKU consistency</b> — LOW</summary>

**Check ID:** `env.product_sku`  
**Risk:** **LOW**  
**Registry definition:** `ExtraChecksKt.java:232`

#### Detection method and meaning

The SKU does not match the device model's specifications; cloud devices often share a generic SKU.

#### Solution

Install the correct regional/SKU firmware and remove generic SKU spoofing. Verify the manufacturer's actual SKU before treating a mismatch as conclusive.

</details>

<a id="key"></a>

## 7. Keys &amp; Integrity Attestation (KEY)

Hardware-backed key attestation, verified boot state, certificate chains, KeyMint/TEE, and provisioning.

<details><summary><b>Boot State from Key Attestation</b> — CRITICAL</summary>

**Check ID:** `key.boot_state`  
**Risk:** **CRITICAL**  
**Registry definition:** `KeyChecks.java:51`

#### Detection method and meaning

Key Attestation is signed by the TEE. Unlike system properties, these values cannot be spoofed in software.

#### Solution

Restore official signed boot images and lock the bootloader only after the entire device is stock. If a key-attestation spoofing module is installed, remove it and reboot before trusting a new result.

</details>

<details><summary><b>Device Lock State from Key Attestation</b> — CRITICAL</summary>

**Check ID:** `key.device_locked`  
**Risk:** **CRITICAL**  
**Registry definition:** `KeyChecks.java:59`

#### Detection method and meaning

deviceLocked=false means that the bootloader allows flashing of any image

#### Solution

A false hardware-attested lock state means the bootloader is unlocked. Fully restore stock firmware before following the manufacturer's locking procedure; locking a modified device can brick it.

</details>

<details><summary><b>Key security level</b> — MEDIUM</summary>

**Check ID:** `key.security_level`  
**Risk:** **MEDIUM**  
**Registry definition:** `KeyChecks.java:67`

#### Detection method and meaning

A software security level means keys are not protected by dedicated hardware.

#### Solution

Software-only keys may be normal on older or low-end devices. Use the device's original hardware-backed keystore and stock firmware; this cannot be upgraded through an app setting.

</details>

<details><summary><b>boot image hash</b> — LOW</summary>

**Check ID:** `key.boot_hash`  
**Risk:** **LOW**  
**Registry definition:** `KeyChecks.java:75`

#### Detection method and meaning

verifiedBootHash in attestation data indicates support for verified boot-chain validation.

#### Solution

Restore official boot/vbmeta images and verified-boot provisioning. An absent or unexpected hash may also reflect device/API limitations, so compare with the same model.

**Capability note:** Missing optional hardware-backed features is not itself a vulnerability and may simply describe the device.

</details>

<details><summary><b>Hardware-Backed Key Status</b> — MEDIUM</summary>

**Check ID:** `key.hardware_backed`  
**Risk:** **MEDIUM**  
**Registry definition:** `KeyChecks.java:83`

#### Detection method and meaning

When the key is generated within the hardware, neither exporting nor copying is possible.

#### Solution

Use the original hardware-backed Android Keystore with stock firmware. Remove software keystore proxies or emulation layers.

</details>

<details><summary><b>StrongBox support</b> — LOW</summary>

**Check ID:** `key.strongbox`  
**Risk:** **LOW**  
**Registry definition:** `KeyChecks.java:91`

#### Detection method and meaning

A dedicated security chip provides stronger key protection; most mid-range devices do not include one.

#### Solution

Lack of StrongBox is normal on many phones and requires no action. Do not treat this informational capability check as a compromise.

**Capability note:** Missing optional hardware-backed features is not itself a vulnerability and may simply describe the device.

</details>

<details><summary><b>Attestation Certificate Chain Origin</b> — HIGH</summary>

**Check ID:** `key.chain_root`  
**Risk:** **HIGH**  
**Registry definition:** `KeyChecksExtraKt.java:26`

#### Detection method and meaning

The chain should root in Google's hardware attestation root. A replaced root indicates software forgery or a self-signed keybox.

#### Solution

Remove custom keybox/attestation modules and restore the device's original provisioned certificates. Manufacturer service may be required if original provisioning was overwritten.

</details>

<details><summary><b>Certificate chain signature verification</b> — CRITICAL</summary>

**Check ID:** `key.chain_verify`  
**Risk:** **CRITICAL**  
**Registry definition:** `KeyChecksExtraKt.java:34`

#### Detection method and meaning

Verify each signature in the chain; any failure indicates a replaced or tampered certificate.

#### Solution

Remove certificate/keybox replacement tooling and restore original device keys and firmware. A broken chain cannot be repaired by changing system properties.

</details>

<details><summary><b>KeyMint/Keymaster version</b> — INFO</summary>

**Check ID:** `key.keymint`  
**Risk:** **INFO**  
**Registry definition:** `KeyChecksExtraKt.java:42`

#### Detection method and meaning

Version information identifies the TEE implementation; an abnormal version may indicate a forged keybox.

#### Solution

This is primarily version information. Restore stock KeyMint/Keymaster services if the implementation is abnormal; otherwise compare the version with the device's official firmware.

**Capability note:** Missing optional hardware-backed features is not itself a vulnerability and may simply describe the device.

</details>

<details><summary><b>Attested Patch Level Consistency</b> — HIGH</summary>

**Check ID:** `key.patch_consistency`  
**Risk:** **HIGH**  
**Registry definition:** `KeyChecksExtraKt.java:50`

#### Detection method and meaning

The patch level in TEE attestation should match system properties; a mismatch indicates a downgrade or modified properties.

#### Solution

Remove security-patch spoofing and install one matching official firmware/security update. The OS-visible and TEE-attested patch levels must come from the same build.

</details>

<details><summary><b>ID Attestation Support Check</b> — LOW</summary>

**Check ID:** `key.id_attestation`  
**Risk:** **LOW**  
**Registry definition:** `KeyChecksExtraKt.java:58`

#### Detection method and meaning

ID attestation can bind the serial number/IMEI to the TEE signature. If it is missing, the device is older.

#### Solution

Missing ID attestation is normal on many older devices and Android versions. No action is required unless the same model is expected to support it.

**Capability note:** Missing optional hardware-backed features is not itself a vulnerability and may simply describe the device.

</details>

<details><summary><b>StrongBox Security Chip</b> — LOW</summary>

**Check ID:** `key.strongbox_support`  
**Risk:** **LOW**  
**Registry definition:** `KeyChecksExtraKt.java:66`

#### Detection method and meaning

Independent security chip resists TEE layer forgery; lack of support is not a security issue in itself

#### Solution

This is a capability report, not a vulnerability. Lack of an independent StrongBox chip cannot be fixed in software.

**Capability note:** Missing optional hardware-backed features is not itself a vulnerability and may simply describe the device.

</details>

<details><summary><b>TEE mixed-use key detection</b> — MEDIUM</summary>

**Check ID:** `key.tee_mixed`  
**Risk:** **MEDIUM**  
**Registry definition:** `KeyChecksExtraKt.java:74`

#### Detection method and meaning

Multiple mixed-purpose key pairs in KeyStore may indicate injected, forged keybox material.

#### Solution

Remove injected keybox material and keystore/TEE spoofing modules, restore original provisioning, and reboot. Preserve evidence before deleting any keys you may need.

</details>

<details><summary><b>Key rotation status</b> — INFO</summary>

**Check ID:** `key.ratchet`  
**Risk:** **INFO**  
**Registry definition:** `KeyChecksExtraKt.java:82`

#### Detection method and meaning

Successful attestation-key rotation helps determine whether the keystore service is hooked.

#### Solution

Use the stock keystore service and remove keymaster hooks. If rotation fails on unmodified firmware, clear only test keys created for diagnostics and retry.

**Capability note:** Missing optional hardware-backed features is not itself a vulnerability and may simply describe the device.

</details>

<details><summary><b>Hardware Keystore Service</b> — MEDIUM</summary>

**Check ID:** `key.hardware_keystore`  
**Risk:** **MEDIUM**  
**Registry definition:** `KeyChecksExtraKt.java:90`

#### Detection method and meaning

A replaced or proxied keystore service can return forged key-attestation results.

#### Solution

Restore the original hardware keystore service and remove proxies/hooks. A replaced keystore service invalidates the trustworthiness of attestation results.

</details>

<details><summary><b>Key Provisioning Status</b> — HIGH</summary>

**Check ID:** `key.provisioning`  
**Risk:** **HIGH**  
**Registry definition:** `KeyChecksExtraKt.java:98`

#### Detection method and meaning

Attestation results are untrustworthy if device keys were not provisioned successfully.

#### Solution

Restore the official firmware and original provisioning. If factory provisioning is damaged or absent, contact the device manufacturer or authorized service; do not substitute a public keybox.

</details>

<a id="app"></a>

## 8. Apps &amp; Accessibility (APP)

Installation state, powerful app permissions, automation, reverse-engineering tools, package residue, and app configuration.

<details><summary><b>Installation Source Check</b> — MEDIUM</summary>

**Check ID:** `app.installer`  
**Risk:** **MEDIUM**  
**Registry definition:** `AppChecksKt.java:39`

#### Detection method and meaning

Apps installed outside an app store are usually sideloaded. Repeated sideloading can indicate device modification.

#### Solution

Install from the original official distribution channel when possible. ADB/manual installation of the English localization is expected to look like sideloading; this is informational unless your policy requires an official-store source.

</details>

<details><summary><b>App Signature Verification</b> — HIGH</summary>

**Check ID:** `app.signature`  
**Risk:** **HIGH**  
**Registry definition:** `AppChecksKt.java:47`

#### Detection method and meaning

A signature mismatch indicates that this app's APK has been repackaged.

#### Solution

Use an intact APK signed by a certificate you trust. The localized APK is signed with the localization certificate documented in its report, so its certificate differs from the original; do not bypass the app's signature logic.

</details>

<details><summary><b>Install Unknown Apps Permission</b> — MEDIUM</summary>

**Check ID:** `app.unknown_sources`  
**Risk:** **MEDIUM**  
**Registry definition:** `AppChecksKt.java:55`

#### Detection method and meaning

Allowing installation from unknown sources lets arbitrary apps be sideloaded onto the device.

#### Solution

Open **Settings → Apps → Special app access → Install unknown apps** and disallow installation for browsers, file managers, and other apps that do not need it. Android-version behavior varies.

</details>

<details><summary><b>Accessibility Service Check</b> — HIGH</summary>

**Check ID:** `app.accessibility`  
**Risk:** **HIGH**  
**Registry definition:** `AppChecksKt.java:63`

#### Detection method and meaning

Malicious accessibility services can read screen content and simulate taps, making them a common entry point for cheats and automation.

#### Solution

Open **Settings → Accessibility** and disable services you do not recognize or need. Keep required accessibility services only if you accept that this check may still flag them.

</details>

<details><summary><b>Device Administrator Check</b> — MEDIUM</summary>

**Check ID:** `app.device_admin`  
**Risk:** **MEDIUM**  
**Registry definition:** `AppChecksKt.java:71`

#### Detection method and meaning

An active device administrator can prevent uninstallation and lock the screen; malware often abuses this capability.

#### Solution

Open **Settings → Security → Device admin apps** and deactivate unused or unrecognized administrators before uninstalling them. Enterprise-managed devices may require an administrator.

</details>

<details><summary><b>Overlay Permission Check</b> — MEDIUM</summary>

**Check ID:** `app.overlay`  
**Risk:** **MEDIUM**  
**Registry definition:** `AppChecksKt.java:79`

#### Detection method and meaning

Overlays can be used for tapjacking attacks or cheat interfaces.

#### Solution

This version checks Ashen Detect's own overlay capability. Revoke **Display over other apps** for Ashen Detect if it was granted, then restart the app.

</details>

<details><summary><b>Usage Access Permission</b> — LOW</summary>

**Check ID:** `app.usage_access`  
**Risk:** **LOW**  
**Registry definition:** `AppChecksKt.java:87`

#### Detection method and meaning

Usage access can reveal when other apps are launched and is a sensitive permission.

#### Solution

This version checks Ashen Detect's own usage-access app-op. Revoke **Usage access** for Ashen Detect if it was granted; the check may then report not granted.

</details>

<details><summary><b>Notification Listener Service</b> — MEDIUM</summary>

**Check ID:** `app.notification_listener`  
**Risk:** **MEDIUM**  
**Registry definition:** `AppChecksKt.java:95`

#### Detection method and meaning

Notification listeners can read notifications from every app and are often used to steal verification codes.

#### Solution

Open **Settings → Notifications → Device &amp; app notifications** and disable listeners you do not need. Legitimate wearable, accessibility, or enterprise listeners may still be flagged.

</details>

<details><summary><b>MT Manager-Type Tools</b> — MEDIUM</summary>

**Check ID:** `app.mt_manager`  
**Risk:** **MEDIUM**  
**Registry definition:** `AppChecksKt.java:103`

#### Detection method and meaning

MT Manager and NP Manager can modify APKs and system files and are reverse-engineering tools.

#### Solution

Uninstall MT Manager, NP Manager, or similar APK-editing tools if you want a stock application environment. Removing the app does not undo modifications already made to other APKs or the system.

</details>

<details><summary><b>Automation Framework Check</b> — HIGH</summary>

**Check ID:** `app.automation`  
**Risk:** **HIGH**  
**Registry definition:** `AppChecksKt.java:111`

#### Detection method and meaning

Automation frameworks such as AutoJS, Tasker, and AutoClicker can simulate user actions and are closely scrutinized by risk-control systems.

#### Solution

Disable and uninstall unused AutoJS, Tasker, AutoClicker, macro, and automation tools, including their accessibility services. Restart the app afterward.

</details>

<details><summary><b>Xposed module list</b> — HIGH</summary>

**Check ID:** `app.module_json`  
**Risk:** **HIGH**  
**Registry definition:** `AppChecksKt.java:119`

#### Detection method and meaning

Module applications declare xposedmodule metadata; scan the package list for module declarations

#### Solution

Disable or uninstall installed Xposed module applications and their framework, then reboot. Removing only the framework manager may leave module packages visible.

</details>

<details><summary><b>Apps with Shared UIDs</b> — MEDIUM</summary>

**Check ID:** `app.shared_uid`  
**Risk:** **MEDIUM**  
**Registry definition:** `AppChecksKt.java:127`

#### Detection method and meaning

Apps sharing a UID can access each other's data, which is a nonstandard configuration.

#### Solution

Review the packages in the expanded evidence. Shared UIDs can be legitimate for vendor/system apps; uninstall only third-party packages you recognize and do not need.

</details>

<details><summary><b>App Sandbox Path Check</b> — HIGH</summary>

**Check ID:** `app.sandbox_path`  
**Risk:** **HIGH**  
**Registry definition:** `AppChecksKt.java:135`

#### Detection method and meaning

A sandbox path outside /data/user/&lt;userId&gt;/ or /data/data/ indicates that an app-cloning tool or container has taken control.

#### Solution

Remove the app from cloning/virtual-space software and install it normally in the main Android user profile. Reinstall after removing the container if its data path remains unusual.

</details>

<details><summary><b>Leftover App Data Check</b> — LOW</summary>

**Check ID:** `app.package_residue`  
**Risk:** **LOW**  
**Registry definition:** `AppChecksKt.java:143`

#### Detection method and meaning

Leftover data directories from uninstalled apps indicate repeated device modification.

#### Solution

Review the named residue before deleting anything. Clear leftovers only for apps you intentionally uninstalled and whose data you no longer need.

</details>

<details><summary><b>Split APK and Repackaging Check</b> — LOW</summary>

**Check ID:** `app.split_apk`  
**Risk:** **LOW**  
**Registry definition:** `AppChecksKt.java:151`

#### Detection method and meaning

A split APK or unknown split packages may indicate that the app has been repackaged.

#### Solution

Split delivery is normal for many Play Store apps and is not automatically repackaging. Reinstall from a trusted source if unknown splits are reported, and preserve the required splits rather than converting them blindly.

**False-positive note:** This configuration can be completely legitimate. Treat the result as information to review, not proof of tampering.

</details>

<details><summary><b>Background restriction status</b> — INFO</summary>

**Check ID:** `app.background_restrict`  
**Risk:** **INFO**  
**Registry definition:** `AppChecksKt.java:159`

#### Detection method and meaning

Background restrictions affect long-running operation; this is a system policy, not a security risk.

#### Solution

This is informational, not a security hit. If background operation is needed, adjust Ashen Detect's battery/background setting according to the manufacturer's instructions.

**False-positive note:** This configuration can be completely legitimate. Treat the result as information to review, not proof of tampering.

</details>

<details><summary><b>System Locale and ROM Match</b> — LOW</summary>

**Check ID:** `app.locale_rom`  
**Risk:** **LOW**  
**Registry definition:** `AppChecksKt.java:167`

#### Detection method and meaning

A severe mismatch between the system language/locale and ROM brand may indicate a default cloud-device profile.

#### Solution

Set your preferred language, region, and time zone normally. A mismatch can be completely legitimate for travelers, imported phones, and custom ROM users; no action is required unless the profile is not yours.

**False-positive note:** This configuration can be completely legitimate. Treat the result as information to review, not proof of tampering.

</details>

<details><summary><b>Terminal applications</b> — MEDIUM</summary>

**Check ID:** `app.terminal`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:280`

#### Detection method and meaning

An installed terminal emulator often accompanies manual device modification.

#### Solution

Uninstall terminal-emulator apps if you do not use them. Their presence alone does not establish root or malicious activity.

</details>

<details><summary><b>Third-party input method detection</b> — LOW</summary>

**Check ID:** `app.ime`  
**Risk:** **LOW**  
**Registry definition:** `ExtraChecksKt.java:288`

#### Detection method and meaning

Third-party input methods can record entered text and present a privacy risk.

#### Solution

Switch to a trusted keyboard and remove unused input methods. Third-party keyboards are legitimate but can access typed text, so this is primarily a privacy warning.

**False-positive note:** This configuration can be completely legitimate. Treat the result as information to review, not proof of tampering.

</details>

<details><summary><b>Default desktop detection</b> — MEDIUM</summary>

**Check ID:** `app.launcher`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:296`

#### Detection method and meaning

A third-party or cloud-device default launcher indicates environment modification.

#### Solution

Use the stock launcher if you want a stock environment. Third-party launchers are legitimate and this result should not be treated as proof of tampering.

**False-positive note:** This configuration can be completely legitimate. Treat the result as information to review, not proof of tampering.

</details>

<details><summary><b>Sideloaded App Ratio</b> — MEDIUM</summary>

**Check ID:** `app.installer_history`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:304`

#### Detection method and meaning

A large number of sideloaded apps indicates a nonstandard user environment.

#### Solution

Review the list of sideloaded apps and remove any you do not trust. A high sideload ratio can be normal for developers and does not require deleting legitimate apps.

**False-positive note:** This configuration can be completely legitimate. Treat the result as information to review, not proof of tampering.

</details>

<details><summary><b>High-risk permission combinations</b> — MEDIUM</summary>

**Check ID:** `app.suspicious_perm`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:312`

#### Detection method and meaning

Apps with accessibility, overlay, and notification-listener access together have full automation capabilities.

#### Solution

Review apps holding accessibility, overlay, and notification-listener access together. Revoke any permissions not strictly required, especially for unrecognized apps.

</details>

<a id="hardware"></a>

## 9. Hardware &amp; Sensors (HARDWARE)

CPU, GPU, SoC, battery, cameras, radios, display, IMEI, MAC addresses, and model-specific capabilities.

<details><summary><b>CPU core count consistency</b> — LOW</summary>

**Check ID:** `hw.cpu_cores`  
**Risk:** **LOW**  
**Registry definition:** `HardwareChecksKt.java:33`

#### Detection method and meaning

A large mismatch between cpuinfo core count and runtime-available cores (excluding big.LITTLE scheduling) may indicate a virtual CPU.

#### Solution

Compare with the real SoC and stock kernel after a clean boot. CPU hotplug, big.LITTLE scheduling, and power saving can change available cores; do not spoof the count.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>CPU frequency detection</b> — LOW</summary>

**Check ID:** `hw.cpu_freq`  
**Risk:** **LOW**  
**Registry definition:** `HardwareChecksKt.java:41`

#### Detection method and meaning

A missing or fixed maximum frequency indicates virtualized CPU information.

#### Solution

Restore stock CPU drivers and remove tuning/virtualization layers. Fixed or hidden frequency nodes may be normal on some kernels.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>GPU renderer detection</b> — MEDIUM</summary>

**Check ID:** `hw.gpu`  
**Risk:** **MEDIUM**  
**Registry definition:** `HardwareChecksKt.java:49`

#### Detection method and meaning

A software renderer such as SwiftShader or llvmpipe indicates that no physical GPU is in use.

#### Solution

Use physical GPU hardware and original drivers. SwiftShader/llvmpipe is expected in some emulators but can also be a legitimate fallback on physical devices.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>Motherboard and platform information</b> — MEDIUM</summary>

**Check ID:** `hw.board`  
**Risk:** **MEDIUM**  
**Registry definition:** `HardwareChecksKt.java:57`

#### Detection method and meaning

Board information conflicts with the declared SoC, indicating device model spoofing.

#### Solution

Install the correct stock firmware and remove board/SoC spoofing. Verify the exact regional hardware variant before comparing names.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>SoC model detection</b> — MEDIUM</summary>

**Check ID:** `hw.soc`  
**Risk:** **MEDIUM**  
**Registry definition:** `HardwareChecksKt.java:65`

#### Detection method and meaning

The SoC model differs from the /sys machine name, indicating device model spoofing.

#### Solution

Restore stock kernel and platform properties matching the actual SoC. `/sys` naming can differ across kernels, so cross-check the manufacturer's specification.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>Thermal Zone Check</b> — LOW</summary>

**Check ID:** `hw.thermal`  
**Risk:** **LOW**  
**Registry definition:** `HardwareChecksKt.java:73`

#### Detection method and meaning

Unexpected thermal-zone counts, names, or fixed temperatures indicate that thermal information may be blocked.

#### Solution

Restore stock kernel thermal configuration and remove thermal-tuning modules. Fixed or hidden thermal values can result from Android permissions and vendor implementation.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>Battery health check</b> — LOW</summary>

**Check ID:** `hw.battery_health`  
**Risk:** **LOW**  
**Registry definition:** `HardwareChecksKt.java:81`

#### Detection method and meaning

Unreadable or abnormal battery health and charge counts may indicate that a cloud device lacks physical battery management.

#### Solution

Use the original battery drivers/firmware and inspect real battery health with manufacturer diagnostics. Missing health/cycle fields are common and do not prove a cloud device.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>Camera capability detection</b> — MEDIUM</summary>

**Check ID:** `hw.camera`  
**Risk:** **MEDIUM**  
**Registry definition:** `HardwareChecksKt.java:89`

#### Detection method and meaning

The number of cameras does not match the model specifications, or there are only virtual cameras

#### Solution

Restore stock camera drivers and permissions, then compare with the exact model's camera count. Virtual cameras and blocked camera access can distort this check.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>Bluetooth capability detection</b> — LOW</summary>

**Check ID:** `hw.bluetooth`  
**Risk:** **LOW**  
**Registry definition:** `HardwareChecksKt.java:97`

#### Detection method and meaning

A mismatch between Bluetooth capabilities and the actual MAC address may indicate a virtual environment.

#### Solution

Enable Bluetooth and restore stock drivers if appropriate. Randomized/private addresses and restricted MAC access can create apparent inconsistencies.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>NFC capability test</b> — INFO</summary>

**Check ID:** `hw.nfc`  
**Risk:** **INFO**  
**Registry definition:** `HardwareChecksKt.java:105`

#### Detection method and meaning

NFC capability statement is a model specification verification item

#### Solution

This is a capability check. Verify whether the exact model includes NFC; absence on models without NFC is normal.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>Fingerprint hardware detection</b> — LOW</summary>

**Check ID:** `hw.fingerprint`  
**Risk:** **LOW**  
**Registry definition:** `HardwareChecksKt.java:113`

#### Detection method and meaning

A fingerprint-hardware declaration that conflicts with the sensor list may indicate device model spoofing.

#### Solution

Check the actual model's biometric hardware and stock sensor services. Lack of an enrolled fingerprint or restricted sensor access should not be confused with missing hardware.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>USB configuration detection</b> — LOW</summary>

**Check ID:** `hw.usb`  
**Risk:** **LOW**  
**Registry definition:** `HardwareChecksKt.java:121`

#### Detection method and meaning

Enabled USB debugging or vendor mode indicates a previous connection to a development environment.

#### Solution

Disconnect development hosts and disable USB debugging or vendor-specific diagnostic modes when not needed. Reboot to restore the normal USB configuration.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>Screen parameter detection</b> — LOW</summary>

**Check ID:** `hw.screen`  
**Risk:** **LOW**  
**Registry definition:** `HardwareChecksKt.java:129`

#### Detection method and meaning

A severe resolution or density mismatch with the device model may indicate a cloud-device virtual display.

#### Solution

Restore the default display resolution, density, and font/display size in Settings and remove screen-casting/cloud-display layers. Custom display settings can be legitimate.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>Graphics API support detection</b> — INFO</summary>

**Check ID:** `hw.vulkan`  
**Risk:** **INFO**  
**Registry definition:** `HardwareChecksKt.java:137`

#### Detection method and meaning

Vulkan support that does not match the GPU model may indicate a replaced rendering layer.

#### Solution

Restore original GPU drivers and compare Vulkan support with the actual GPU. This is informational and varies by Android/driver version.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>Detailed list of sensors</b> — LOW</summary>

**Check ID:** `hw.sensors_detail`  
**Risk:** **LOW**  
**Registry definition:** `HardwareChecksKt.java:145`

#### Detection method and meaning

Record the sensor list for comparison with model specifications

#### Solution

Use this as an inventory, not a standalone verdict. Compare the listed sensors with the exact model and check permissions before attempting any remediation.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>IMEI consistency detection</b> — HIGH</summary>

**Check ID:** `hw.imei`  
**Risk:** **HIGH**  
**Registry definition:** `ExtraChecksKt.java:320`

#### Detection method and meaning

An all-zero or fixed IMEI (000000000000000 / 1234567890) is a typical cloud-device or emulator indicator.

#### Solution

On physical hardware, verify the IMEI through manufacturer/system diagnostics and restore original provisioning if it is invalid. Emulator all-zero/fixed IMEIs require physical hardware; never replace identifiers with someone else's.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>MAC and property consistency</b> — MEDIUM</summary>

**Check ID:** `hw.mac_consistency`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:328`

#### Detection method and meaning

The network interface's actual MAC address differs from the reported property, indicating spoofing.

#### Solution

Disable MAC/property spoofing and restore stock network drivers. Account for Android's per-network randomized MAC and restricted access before treating a mismatch as tampering.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>Battery cycle count</b> — LOW</summary>

**Check ID:** `hw.battery_cycle`  
**Risk:** **LOW**  
**Registry definition:** `ExtraChecksKt.java:336`

#### Detection method and meaning

A missing or zero cycle count may indicate that a cloud device lacks a physical battery-management chip.

#### Solution

No software fix is normally required. Many devices do not expose cycle count; compare with manufacturer diagnostics instead of inventing a value.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>Device name consistency</b> — MEDIUM</summary>

**Check ID:** `hw.device_name`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:344`

#### Detection method and meaning

ro.product.device differs from ro.boot.hardware, indicating device model spoofing.

#### Solution

Remove model spoofing and install stock firmware for the real device variant so product and boot hardware names are consistent.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<details><summary><b>SoC vendor testing</b> — LOW</summary>

**Check ID:** `hw.soc_vendor`  
**Risk:** **LOW**  
**Registry definition:** `ExtraChecksKt.java:352`

#### Detection method and meaning

SoC vendor field is missing; this is normal on some platforms

#### Solution

This is a low-severity compatibility check. Missing vendor fields are normal on some platforms; use stock drivers and no action is needed if the hardware is genuine.

**Compatibility note:** Hardware exposure varies by model, Android version, permissions, and vendor drivers. Compare with the exact device specification before treating this as a hit.

</details>

<a id="network"></a>

## 10. Network &amp; Configuration (NETWORK)

Proxies, VPNs, DNS, hosts, CA certificates, packet-capture ports, routes, and socket state.

<details><summary><b>System proxy detection</b> — HIGH</summary>

**Check ID:** `net.proxy`  
**Risk:** **HIGH**  
**Registry definition:** `NetworkChecksKt.java:39`

#### Detection method and meaning

A system proxy routes traffic through an intermediary and is common in packet-capture and cloud-device environments.

#### Solution

Open **Settings → Network → Proxy** (path varies) and disable manual/global proxies, including packet-capture apps. Disconnect and reconnect before rescanning.

</details>

<details><summary><b>VPN and TUN detection</b> — HIGH</summary>

**Check ID:** `net.vpn`  
**Risk:** **HIGH**  
**Registry definition:** `NetworkChecksKt.java:47`

#### Detection method and meaning

A VPN routes all traffic through its tunnel and is usually classified as high risk by risk-control systems.

#### Solution

Disconnect VPN, TUN-based filters, ad blockers, and packet-capture apps. Also remove always-on VPN if enabled, then rescan on a direct connection.

</details>

<details><summary><b>Hosts file changes</b> — HIGH</summary>

**Check ID:** `net.hosts`  
**Risk:** **HIGH**  
**Registry definition:** `NetworkChecksKt.java:55`

#### Detection method and meaning

Custom hosts entries can hijack domains or block verification servers.

#### Solution

Restore the original hosts configuration and remove ad-blocking/root modules that modified it. A stock firmware restore is safest if system partitions were changed.

</details>

<details><summary><b>DNS configuration check</b> — MEDIUM</summary>

**Check ID:** `net.dns`  
**Risk:** **MEDIUM**  
**Registry definition:** `NetworkChecksKt.java:63`

#### Detection method and meaning

Non-carrier DNS servers may redirect traffic through a proxy.

#### Solution

Set Private DNS to Automatic/off and restore the normal carrier or trusted network DNS. Custom DNS can be legitimate but may still trigger this heuristic.

</details>

<details><summary><b>User certificate detection</b> — HIGH</summary>

**Check ID:** `net.ca`  
**Risk:** **HIGH**  
**Registry definition:** `NetworkChecksKt.java:71`

#### Detection method and meaning

User-installed CA certificates enable HTTPS decryption and are a prerequisite for packet capture.

#### Solution

Open user CA-certificate settings and remove capture-tool or unrecognized user certificates you no longer need. Do not remove corporate certificates required by your organization.

</details>

<details><summary><b>Cacerts mount detection</b> — HIGH</summary>

**Check ID:** `net.cacerts_mount`  
**Risk:** **HIGH**  
**Registry definition:** `NetworkChecksKt.java:79`

#### Detection method and meaning

A mount over the system certificate directory is a common way to bypass certificate validation.

#### Solution

Disable the module mounting over the system CA directory and restore stock certificate storage and mounts, then reboot.

</details>

<details><summary><b>Common packet capture port detection</b> — MEDIUM</summary>

**Check ID:** `net.port_scan`  
**Risk:** **MEDIUM**  
**Registry definition:** `NetworkChecksKt.java:87`

#### Detection method and meaning

Proxy ports such as 8080/8888/3128 are listening on this machine, indicating that a packet capture tool is running.

#### Solution

Identify and stop the local proxy/capture service listening on the named port. Ports 8080/8888/3128 can also be used by legitimate development tools.

</details>

<details><summary><b>WiFi information detection</b> — LOW</summary>

**Check ID:** `net.wifi`  
**Risk:** **LOW**  
**Registry definition:** `NetworkChecksKt.java:95`

#### Detection method and meaning

WiFi name contains a cloud-device/test identifier, or WiFi information is unavailable.

#### Solution

Use a normal trusted Wi-Fi network and grant required nearby/location permissions. Test/lab SSIDs or hidden Wi-Fi information can trigger this low-severity result.

</details>

<details><summary><b>Cellular network information</b> — MEDIUM</summary>

**Check ID:** `net.cellular`  
**Risk:** **MEDIUM**  
**Registry definition:** `NetworkChecksKt.java:103`

#### Detection method and meaning

Phone capability with completely missing carrier information is a typical cloud-device or emulator indicator.

#### Solution

Use a working SIM/baseband on a physical phone if cellular capability is expected. Wi-Fi-only tablets and no-SIM devices can legitimately lack carrier data.

</details>

<details><summary><b>Cleartext Traffic Policy</b> — LOW</summary>

**Check ID:** `net.cleartext`  
**Risk:** **LOW**  
**Registry definition:** `NetworkChecksKt.java:111`

#### Detection method and meaning

Allowing cleartext HTTP weakens communication security; this is a configuration finding.

#### Solution

This is an app configuration finding, not a device compromise. No user action is normally required; developers should disable unnecessary cleartext HTTP in a future build.

</details>

<details><summary><b>Captive Portal configuration</b> — LOW</summary>

**Check ID:** `net.captive`  
**Risk:** **LOW**  
**Registry definition:** `NetworkChecksKt.java:119`

#### Detection method and meaning

A private connectivity-check server may be used to fake network connectivity (common on cloud devices).

#### Solution

Restore the default Android captive-portal check settings and remove cloud-device/network-spoofing configuration. A private connectivity server can also be an intentional enterprise setting.

</details>

<details><summary><b>Network socket statistics</b> — LOW</summary>

**Check ID:** `net.socket_state`  
**Risk:** **LOW**  
**Registry definition:** `NetworkChecksKt.java:127`

#### Detection method and meaning

An unusually high socket count for this process may indicate traffic forwarding or tunneling.

#### Solution

Close proxy/tunnel/forwarding tools and restart the app. Socket counts vary naturally, so compare repeated measurements rather than acting on one high value.

</details>

<details><summary><b>Routing table detection</b> — MEDIUM</summary>

**Check ID:** `net.route`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:360`

#### Detection method and meaning

An abnormal default route appears in the routing table, indicating that traffic is redirected.

#### Solution

Disconnect VPNs, proxy apps, tethering, and unusual network interfaces; restore normal Wi-Fi/cellular routing and reconnect. Corporate networks may intentionally add routes.

</details>

<details><summary><b>Extended port scanning</b> — LOW</summary>

**Check ID:** `net.port_ext`  
**Risk:** **LOW**  
**Registry definition:** `ExtraChecksKt.java:368`

#### Detection method and meaning

Common debugging/proxy port listening (9000/9099/5037, etc.)

#### Solution

Stop the debugging or proxy service on the named port and disable its autostart configuration. Ports such as 5037 can be expected while ADB is running.

</details>

<details><summary><b>IPv6 Status Check</b> — LOW</summary>

**Check ID:** `net.ipv6`  
**Risk:** **LOW**  
**Registry definition:** `ExtraChecksKt.java:376`

#### Detection method and meaning

IPv6 may bypass IPv4 proxy rules and is often turned off in packet capture environments.

#### Solution

No action is normally required. Restore the network's normal IPv6 setting if a capture tool disabled it, but IPv6 availability itself is not a security verdict.

</details>

<details><summary><b>Socket ownership statistics</b> — LOW</summary>

**Check ID:** `net.socket_owner`  
**Risk:** **LOW**  
**Registry definition:** `ExtraChecksKt.java:384`

#### Detection method and meaning

Statistics on the number of sockets and connection status of this process

#### Solution

Treat this as diagnostic socket inventory. Close forwarding tools and restart the app if the counts are unexpected; otherwise no remediation is required.

</details>

<details><summary><b>WiFi P2P capabilities</b> — INFO</summary>

**Check ID:** `net.wifi_p2p`  
**Risk:** **INFO**  
**Registry definition:** `ExtraChecksKt.java:392`

#### Detection method and meaning

Checks the WiFi Direct capability declaration against device-model specifications.

#### Solution

Verify Wi-Fi Direct support for the exact model and restore stock Wi-Fi drivers if needed. Missing P2P support is normal on some devices.

</details>

<a id="sidechannel"></a>

## 11. Side Channels &amp; Kernel Rendering (SIDECHANNEL)

Timing differences, KGSL/GPU interfaces, enumeration consistency, maps, and interception side effects.

<details><summary><b>KGSL DEVICE_SHADOW query</b> — HIGH</summary>

**Check ID:** `side.kgsl_query`  
**Risk:** **HIGH**  
**Registry definition:** `SideChannelChecksKt.java:27`

#### Detection method and meaning

Interception of KGSL shadow queries can reveal cloud-phone environments and kernel-level injection.

#### Solution

Restore the original Qualcomm GPU kernel driver and remove graphics interception modules. If KGSL is unavailable on a non-Qualcomm device, this may be an unsupported-platform result.

**Stability note:** Timing, maps, and visibility checks can vary with system load and Android version. Confirm a persistent result across several clean-boot scans.

</details>

<details><summary><b>KGSL device type</b> — HIGH</summary>

**Check ID:** `side.kgsl_type`  
**Risk:** **HIGH**  
**Registry definition:** `SideChannelChecksKt.java:35`

#### Detection method and meaning

A physical device's GPU node must be a character device; a regular file indicates an intermediate layer.

#### Solution

Restore the stock KGSL character device and kernel/graphics stack. A regular file at the GPU path indicates replacement, subject to platform support.

**Stability note:** Timing, maps, and visibility checks can vary with system load and Android version. Confirm a persistent result across several clean-boot scans.

</details>

<details><summary><b>KGSL Device Access Check</b> — MEDIUM</summary>

**Check ID:** `side.kgsl_open`  
**Risk:** **MEDIUM**  
**Registry definition:** `SideChannelChecksKt.java:43`

#### Detection method and meaning

Apps normally cannot open the GPU device directly; unexpected success indicates relaxed permissions.

#### Solution

Restore default GPU-node permissions and SELinux policy. Unexpected direct access usually follows a kernel, driver, or permissions modification.

**Stability note:** Timing, maps, and visibility checks can vary with system load and Android version. Confirm a persistent result across several clean-boot scans.

</details>

<details><summary><b>KGSL shadow mapping detection</b> — HIGH</summary>

**Check ID:** `side.kgsl_shadow`  
**Risk:** **HIGH**  
**Registry definition:** `SideChannelChecksKt.java:51`

#### Detection method and meaning

An oversized GPU shadow buffer or abnormal mapping properties are typical signs of kernel-level rendering interception.

#### Solution

Remove graphics interception/injection modules and restore the stock GPU driver. Reboot and repeat because mapping details depend on the graphics runtime.

**Stability note:** Timing, maps, and visibility checks can vary with system load and Android version. Confirm a persistent result across several clean-boot scans.

</details>

<details><summary><b>KGSL shadow read-only mapping</b> — MEDIUM</summary>

**Check ID:** `side.kgsl_shadow_ro`  
**Risk:** **MEDIUM**  
**Registry definition:** `SideChannelChecksKt.java:59`

#### Detection method and meaning

The shadow mapping should be read-only; the presence of a writable mapping indicates that there is code writing data into it.

#### Solution

Restore the original GPU driver and remove components writing to shadow mappings. Confirm the mapping evidence is actually KGSL-related before changing the system.

**Stability note:** Timing, maps, and visibility checks can vary with system load and Android version. Confirm a persistent result across several clean-boot scans.

</details>

<details><summary><b>GPU model consistency</b> — MEDIUM</summary>

**Check ID:** `side.gpu_consistency`  
**Risk:** **MEDIUM**  
**Registry definition:** `SideChannelChecksKt.java:67`

#### Detection method and meaning

The sysfs GPU model does not match the SoC declaration, indicating that the GPU information has been forged.

#### Solution

Remove GPU/SoC spoofing and restore the original graphics/platform drivers. Compare against the exact hardware variant.

**Stability note:** Timing, maps, and visibility checks can vary with system load and Android version. Confirm a persistent result across several clean-boot scans.

</details>

<details><summary><b>SELinux access timing</b> — MEDIUM</summary>

**Check ID:** `side.selinux_timing`  
**Risk:** **MEDIUM**  
**Registry definition:** `SideChannelChecksKt.java:75`

#### Detection method and meaning

Access denied by SELinux is often significantly slower than normal paths; timing differences may reflect policy interception layers

#### Solution

Reboot and rescan while idle, then remove SELinux/policy interception modules if the difference is stable. Timing alone is not conclusive on a busy device.

**Stability note:** Timing, maps, and visibility checks can vary with system load and Android version. Confirm a persistent result across several clean-boot scans.

</details>

<details><summary><b>Binder Call Timing</b> — MEDIUM</summary>

**Check ID:** `side.binder_timing`  
**Risk:** **MEDIUM**  
**Registry definition:** `SideChannelChecksKt.java:83`

#### Detection method and meaning

Proxying Binder calls adds fixed overhead; measuring system-service call latency can identify it.

#### Solution

Close debugging, hooking, and tracing tools; reboot and repeat. Persistent overhead on stock hardware should be compared with another clean device of the same model.

**Stability note:** Timing, maps, and visibility checks can vary with system load and Android version. Confirm a persistent result across several clean-boot scans.

</details>

<details><summary><b>Enumeration consistency check</b> — HIGH</summary>

**Check ID:** `side.enum_consistency`  
**Risk:** **HIGH**  
**Registry definition:** `SideChannelChecksKt.java:91`

#### Detection method and meaning

The same information obtained through different interfaces should be consistent; inconsistency means that some interfaces are intercepted and return forged results.

#### Solution

Disable modules that intercept file/package/property enumeration and reboot. Use the two values in the expanded evidence to identify the affected interface.

**Stability note:** Timing, maps, and visibility checks can vary with system load and Android version. Confirm a persistent result across several clean-boot scans.

</details>

<details><summary><b>Stat timing side channel</b> — LOW</summary>

**Check ID:** `side.stat_timing`  
**Risk:** **LOW**  
**Registry definition:** `SideChannelChecksKt.java:99`

#### Detection method and meaning

Repeated stat calls on the same path have different cache-hit and storage-access latencies; abnormally consistent values indicate interception.

#### Solution

Repeat after the device becomes idle and after a clean boot. Storage caching and system load make this low-severity timing check prone to false positives.

**Stability note:** Timing, maps, and visibility checks can vary with system load and Android version. Confirm a persistent result across several clean-boot scans.

</details>

<details><summary><b>Kernel thread visibility</b> — LOW</summary>

**Check ID:** `side.kernel_threads`  
**Risk:** **LOW**  
**Registry definition:** `SideChannelChecksKt.java:107`

#### Detection method and meaning

Hidden kernel threads are usually a side effect of kernel-level concealment.

#### Solution

Restore the stock `/proc` and kernel configuration without thread-hiding modules. Android hidepid and vendor kernels can also change visibility.

**Stability note:** Timing, maps, and visibility checks can vary with system load and Android version. Confirm a persistent result across several clean-boot scans.

</details>

<details><summary><b>System call cost baseline</b> — LOW</summary>

**Check ID:** `side.syscall_cost`  
**Risk:** **LOW**  
**Registry definition:** `SideChannelChecksKt.java:115`

#### Detection method and meaning

Abnormally high system-call latency usually indicates an additional interception layer.

#### Solution

Reboot, stop tracing/hooking tools, and measure again while idle. Do not treat a single slow syscall baseline as proof of interception.

**Stability note:** Timing, maps, and visibility checks can vary with system load and Android version. Confirm a persistent result across several clean-boot scans.

</details>

<details><summary><b>maps entry consistency</b> — MEDIUM</summary>

**Check ID:** `side.maps_count`  
**Risk:** **MEDIUM**  
**Registry definition:** `ExtraChecksKt.java:400`

#### Detection method and meaning

A large difference between Java and native maps results indicates that one read path may be intercepted.

#### Solution

Restart the app without instrumentation and compare Java/native maps again. Runtime changes during enumeration can create legitimate count differences.

**Stability note:** Timing, maps, and visibility checks can vary with system load and Android version. Confirm a persistent result across several clean-boot scans.

</details>

<details><summary><b>Property reading timing</b> — LOW</summary>

**Check ID:** `side.prop_timing`  
**Risk:** **LOW**  
**Registry definition:** `ExtraChecksKt.java:408`

#### Detection method and meaning

Abnormal property-read latency indicates that SystemProperties may be proxied.

#### Solution

Remove property-proxy/hook modules, reboot, and repeat while idle. System load and property caching can cause variable readings.

**Stability note:** Timing, maps, and visibility checks can vary with system load and Android version. Confirm a persistent result across several clean-boot scans.

</details>

---

## Appendix A — What to include in a useful bug report

When a result appears on a completely stock physical device, record:

- Ashen Detect version and the exact check ID;
- phone model, regional/SKU variant, Android version, build fingerprint, kernel version, and security patch level;
- whether the bootloader is locked and whether any root, module, debugger, VPN, work profile, or accessibility service is active;
- the complete expanded evidence, with personal identifiers redacted;
- whether the result repeats after a clean boot and while the device is idle;
- a comparison with another unit of the same model, if available.

## Appendix B — Coverage verification

This guide contains **275 unique check IDs**. Category totals: **ROOT 47**, **HOOK 45**, **KERNEL 32**, **DEBUG 19**, **VIRTUAL 22**, **ENV 21**, **KEY 16**, **APP 22**, **HARDWARE 20**, **NETWORK 17**, **SIDECHANNEL 14**.

The accompanying `AshenDetect_Checks_Index.json` preserves the machine-readable ID, English title, category, risk, translated built-in explanation, and decompiled source location for every entry.
