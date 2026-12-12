# Kế hoạch & feasibility

## Vì sao iDroid làm được, và W10M khác chỗ nào

iDroid chạy được vì iOS và Android **cùng arm64**: chỉ cần thay kernel (bắt syscall, trả lời thay XNU). Với W10M:

- **ISA**: userland W10M là **ARM32**. Cần CPU hỗ trợ AArch32 ở EL0 (kernel Linux `CONFIG_COMPAT`). Máy Android 64-bit-only (nhiều dòng 2023+) không chạy được → cần dynamic binary translator (đề xuất: tự viết nhỏ, hoặc nhúng QEMU user-mode) làm đường fallback.
- **Kernel API**: phải hiện thực lại `ntoskrnl` (Nt*/Zw*, object manager, memory manager, ALPC, registry, I/O) và `win32k` (windowing, GDI, input) — phần lớn shell W10M (Start, XAML, Composition) phụ thuộc win32k/DWM.
- **Driver kernel-mode** (`.sys`) không chạy được → phải thay bằng các "thiết bị mô tả sẵn" (display, touch, audio, network) như iDroid làm với IOKit.
- **Boot chain** (UEFI/Windows Boot Manager) bỏ qua: `ntkernel` nạp thẳng `smss.exe` rồi `csrss`/`wininit`/`services`.

## Phương án

| | A. NT personality (kiểu iDroid) — **đề xuất** | B. Full-system emulation (QEMU/TCG) |
| --- | --- | --- |
| Tốc độ | Phụ thuộc translator ARM32 (Nothing Phone 3 không có AArch32) | Chậm (TCG) hoặc cần KVM (không có trên app thường) |
| Độ khó | Rất cao (viết lại NT) | Thấp hơn về kernel, nhưng cần board/driver W10M boot được |
| Không root | Có | Có (nhưng chậm) |

Chọn **A**, giữ **B** làm đường kiểm chứng (so sánh hành vi với kernel thật).

## Lộ trình

- **M0 — Spike trên Nothing Phone 3 (gate quyết định)**
  Máy mục tiêu: Snapdragon 8s Gen 4 (Cortex-X4 + A720 + A520, Armv9.2), Adreno 825, Android 15 (kernel 6.6).
  Các core Armv9 này **không có AArch32 ở EL0** (cần xác nhận trên máy), nên **bắt buộc có translator ARM32 → arm64**; không có đường native.
  1. **M0.1 — Xác nhận môi trường** (`spikes/m0-probe`): đọc `/proc/cpuinfo`, thử chạy binary armv7 tĩnh (kỳ vọng: `Exec format error`), kiểm tra `seccomp` (user-notif / `SECCOMP_RET_TRAP`), `mmap` PROT_EXEC trong app sandbox, giới hạn phantom process. Kết quả ghi vào `docs/m0-results.md`.
  2. **M0.2 — Translator tối thiểu** (`spikes/m0-translator`): interpreter ARM/Thumb-2 (integer, branch, load/store, `svc`) chạy một ELF armv7 tĩnh "hello"; đo tốc độ. Chưa cần JIT.
  3. **M0.3 — PE loader**: parse PE/COFF ARMNT (Thumb-2), map section, xử lý relocation + import; nạp `ntdll.dll` thật từ firmware do người dùng cung cấp.
  4. **M0.4 — Syscall đầu tiên**: translator bắt `svc` kiểu NT, `ntkernel` trả lời `NtWriteFile` / `NtTerminateProcess`; chạy một exe ARM32 tự build in ra chuỗi.
  - **Tiêu chí qua cổng**: M0.4 chạy được trên Nothing Phone 3 và interpreter đủ nhanh (ước lượng ≥ 50–100× chậm hơn native là chấp nhận được cho giai đoạn đầu; mục tiêu cuối là JIT ≤ 3–5×). Nếu không → chuyển phương án B hoặc dừng.
  - **Rủi ro chính**: hiệu năng translator (shell XAML/Composition nặng), JIT bị hạn chế bởi W^X/SELinux của app (cần kiểm tra ở M0.1), MTE/PAC bật mặc định trên Armv9.
- **M1 — Console userland**: `smss`, `cmd.exe` chạy được; object manager, handle table, section/VM, file system map vào thư mục app.
- **M2 — Services**: registry hive, ALPC, `csrss`, `wininit`, `services.exe`.
- **M3 — Graphics/Input**: framebuffer + `win32k` tối thiểu, touch → input, audio.
- **M4 — Shell**: Start screen / Action Center khởi động được.
- **M5 — Ứng dụng**: cài `.appx`/`.xap`, mạng, GPU (Vulkan).

## Việc cần quyết định sớm

1. ~~License~~: GPL-3.0-or-later (đã chọn).
2. ~~Thiết bị mục tiêu~~: Nothing Phone 3 (đã chọn).
3. Nguồn firmware chính thức người dùng dùng (FFU Lumia/Windows 10 Mobile build cuối 15254).
