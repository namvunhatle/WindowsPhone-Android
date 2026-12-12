# WindowsPhone-Android

Chạy **Windows 10 Mobile** (ARM) trong một app Android thông thường — không root, không flash — theo hướng của [iDroid](https://github.com/tiann/iDroid): không emulate phần cứng, chỉ thay **kernel** bằng một chương trình userland.

> **Trạng thái: ý tưởng / nghiên cứu (M0).** Chưa có code chạy được. Máy mục tiêu: Nothing Phone 3 (Snapdragon 8s Gen 4). Xem [docs/plan.md](docs/plan.md) để biết hướng đi, rủi ro và lộ trình.

## Ý tưởng

| iDroid (iOS) | Dự án này (W10M) |
| --- | --- |
| `ikernel` đóng vai XNU | `ntkernel` đóng vai NT (`ntoskrnl` + `win32k`) |
| Bắt `svc #0x80` bằng `seccomp` | Bắt `svc #0` (NT syscall) bằng `seccomp`/ptrace |
| Dùng nguyên dyld shared cache của Apple | Dùng nguyên `ntdll.dll`, `kernelbase.dll`, ... từ firmware W10M |
| Firmware tải từ server Apple | Firmware (FFU) do **người dùng tự cung cấp**; repo không chứa code/binary của Microsoft |

## Khác biệt khó so với iOS

1. **Userland của W10M là ARM32 (Thumb-2)**, nhiều SoC Android mới đã bỏ AArch32 → cần fallback bằng CPU translator.
2. **NT lớn hơn nhiều**: ~500 syscall `Nt*` + ~1000+ syscall `win32k` (`NtUser*`/`NtGdi*`), ALPC, registry hive, session manager, driver model.
3. Không có hệ sinh thái dev/doc đầy đủ như iOS-side của iDroid; phải dựa vào tài liệu công khai và reverse-engineering clean-room.

## Cấu trúc dự kiến

```
app/        Android app (Kotlin) — UI, input, audio, quản lý firmware
ntkernel/   Kernel NT thay thế (C++20, arm64)
tools/      Công cụ chuẩn bị firmware (FFU -> rootfs)
docs/       Kế hoạch, kiến trúc, ghi chú reverse
spikes/     Thí nghiệm feasibility (M0)
```

## Pháp lý

Không phân phối phần mềm của Microsoft. Firmware phải do người dùng cung cấp. Đóng góp theo quy tắc **clean-room** (không dùng code Windows bị rò rỉ).

## License

[GPL-3.0-or-later](LICENSE). Xem [CONTRIBUTING.md](CONTRIBUTING.md) cho commit convention, clean-room policy và quy trình PR.

## Credits

- Ý tưởng kiến trúc: [iDroid](https://github.com/tiann/iDroid) (GPL-3.0) — chưa sao chép code; nếu sau này tái dùng, ghi rõ ở đây.
