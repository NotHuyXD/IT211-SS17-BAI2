import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;
import java.io.IOException;
import com.example.project.jwt.JwtTokenProvider;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    @Autowired
    private JwtTokenProvider tokenProvider;

    @Autowired
    private UserDetailsService userDetailsService;

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        try {
            // 1. Trích xuất chuỗi JWT từ Request
            String jwt = getJwtFromRequest(request);

            // 2. Kiểm tra JWT có tồn tại không
            if (StringUtils.hasText(jwt)) {

                // 3. Tách lấy username từ JWT TRƯỚC (chưa cần validate logic toàn diện)
                String username = tokenProvider.getUsernameFromJWT(jwt);

                // 4. Tải thông tin người dùng từ Database lên thông qua username
                UserDetails userDetails = userDetailsService.loadUserByUsername(username);

                // 5. Xác thực token kết hợp với UserDetails (Truyền đúng tham số để so sánh)
                if (tokenProvider.validateToken(jwt, userDetails)) {

                    // 6. Nếu mọi thứ hợp lệ, tạo một tấm thẻ thông hành (Authentication)
                    UsernamePasswordAuthenticationToken authentication =
                            new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());

                    // Gắn thêm các chi tiết của Request hiện tại (ví dụ: Địa chỉ IP, Session ID...)
                    authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

                    // 7. BƯỚC CỐT LÕI: Đeo thẻ cho user bằng cách lưu vào SecurityContext
                    // Kể từ dòng này, Spring Security chính thức công nhận user đã đăng nhập hợp lệ
                    SecurityContextHolder.getContext().setAuthentication(authentication);
                }
            }
        } catch (Exception ex) {
            // Ném log nếu có lỗi xảy ra (Token hết hạn, sai chữ ký, v.v.)
            logger.error("Could not set user authentication in security context", ex);
        }

        // 8. Chuyển Request đi tiếp đến các Filter khác hoặc Controller
        filterChain.doFilter(request, response);
    }

    private String getJwtFromRequest(HttpServletRequest request) {
        String bearerToken = request.getHeader("Authorization");
        // Kiểm tra header Authorization có chứa chuỗi "Bearer " không
        if (StringUtils.hasText(bearerToken) && bearerToken.startsWith("Bearer ")) {
            return bearerToken.substring(7); // Cắt bỏ 7 ký tự "Bearer " để lấy đúng chuỗi JWT
        }
        return null;
    }
}