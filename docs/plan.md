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
| Tốc độ | Gần native (nếu có AArch32) | Chậm (TCG) hoặc cần KVM (không có trên app thường) |
| Độ khó | Rất cao (viết lại NT) | Thấp hơn về kernel, nhưng cần board/driver W10M boot được |
| Không root | Có | Có (nhưng chậm) |

Chọn **A**, giữ **B** làm đường kiểm chứng (so sánh hành vi với kernel thật).

## Lộ trình

- **M0 — Spike (gate quyết định)**
  - Kiểm tra AArch32 EL0 trên thiết bị mục tiêu (`/proc/cpuinfo`, chạy thử binary armv7 tĩnh).
  - Parser PE/COFF ARM Thumb-2 + loader tối thiểu.
  - Chạy 1 exe ARM32 "hello" tự build với `ntdll.dll` thật từ firmware, bắt `svc #0`, hiện thực `NtWriteFile`/`NtTerminateProcess`.
  - Nếu M0 không qua → chuyển phương án B hoặc dừng.
- **M1 — Console userland**: `smss`, `cmd.exe` chạy được; object manager, handle table, section/VM, file system map vào thư mục app.
- **M2 — Services**: registry hive, ALPC, `csrss`, `wininit`, `services.exe`.
- **M3 — Graphics/Input**: framebuffer + `win32k` tối thiểu, touch → input, audio.
- **M4 — Shell**: Start screen / Action Center khởi động được.
- **M5 — Ứng dụng**: cài `.appx`/`.xap`, mạng, GPU (Vulkan).

## Việc cần quyết định sớm

1. License của repo.
2. Thiết bị mục tiêu M0 (cần máy có AArch32 EL0 để thử nhanh).
3. Nguồn firmware chính thức người dùng dùng (FFU Lumia/Windows 10 Mobile build cuối 15254).
