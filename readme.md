Nhìn vào phương thức doFilterInternal trong đoạn code cũ, có 2 sai lầm chí mạng dẫn đến việc xác thực thất bại:

Lỗi truyền tham số null vào validateToken (Sai trình tự):
Đoạn code cũ gọi tokenProvider.validateToken(jwt, null). Theo cấu trúc chuẩn của các thư viện JWT trong Spring (tham chiếu từ tài liệu), hàm validateToken làm 2 việc: kiểm tra chữ ký/thời hạn của token, VÀ kiểm tra xem username bên trong token có khớp với username của đối tượng UserDetails đang truy cập hay không (username.equals(userDetails.getUsername())).
Việc bạn truyền null vào khiến hàm này bị ném ngoại lệ NullPointerException hoặc trả về false. Do đó, chương trình không bao giờ chạy vào bên trong khối lệnh if.

Thiết lập Security Context bị bỏ quên (Lỗi nghiêm trọng nhất):
Giả sử hàm validateToken của bạn thực sự bỏ qua tham số null và trả về true. Code cũ của bạn chỉ đơn thuần tải UserDetails từ database lên:
UserDetails userDetails = userDetailsService.loadUserByUsername(username);
...và sau đó không làm gì cả! Spring Security giống như một người bảo vệ tòa nhà. Bạn đã lấy được "hồ sơ nhân viên" (UserDetails), nhưng bạn lại không in thẻ và đeo lên cổ cho họ (SecurityContextHolder). Vì không có thẻ, hệ thống mặc định coi đây là khách vãng lai (Anonymous User) và lập tức chặn đứng (403 Forbidden) khi họ đòi vào kho hàng.