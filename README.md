# SavePassword v1.1 - Quản Lý Mật Khẩu Bảo Mật Cao

## Lưu ý quan trọng để không mất dữ liệu khi tắt trình duyệt
1. **Trên Chrome / Edge:** Hãy luôn dùng nút xanh dương **"Mở File Vault (Tự động lưu trực tiếp - Chrome/Edge)"** ở màn hình đăng nhập. Khi đó, mỗi lần bạn Thêm/Sửa/Xóa tài khoản, ứng dụng sẽ tự động mã hóa và ghi đè trực tiếp xuống file `.json` trên máy tính.
2. **Khi mở lại trình duyệt:** Vì lý do bảo mật, trình duyệt không tự lưu mật khẩu hay quyền truy cập file qua các lần tắt trình duyệt. Bạn chỉ cần chọn lại file `.json` đó và nhập Master Password để mở toàn bộ dữ liệu đã lưu.
3. **Trên Firefox / Safari:** Các trình duyệt này không hỗ trợ ghi trực tiếp file nên ứng dụng sẽ cảnh báo nếu bạn tắt tab mà chưa bấm **"Backup JSON Mã Hóa"**.
