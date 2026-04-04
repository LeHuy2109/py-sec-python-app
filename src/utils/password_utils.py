import secrets
import string
import math


class PasswordUtils:

    # Biến lưu chính sách mật khẩu 
    MIN_LENGTH = 10
    RECOMMENDED_LENGTH = 14
    GENERATOR_DEFAULT_LENGTH = 16
    GENERATOR_MIN_LENGTH = 10
    GENERATOR_MAX_LENGTH = 64
    _UNICODE_CHARSET_BONUS = 100

    @staticmethod
    def generate_password(
        length: int = 16,
        use_uppercase: bool = True,
        use_lowercase: bool = True,
        use_digits: bool = True,
        use_symbols: bool = True
    ) -> str:
        """
        Tạo một mật khẩu ngẫu nhiên an toàn theo tiêu chí mật mã học.

        Chắc chắn ít nhất một ký tự từ mỗi nhóm được chọn có tồn tại trong mật khẩu tạo ra.

        Các đối số:
            length: độ dài mật khẩu (tối thiểu 10)
            use_uppercase: Thêm chữ in hoa
            use_lowercase: Thêm chữ thường
            use_digits: Thêm chữ số
            use_symbols: Thêm ký tự đặc biệt

        Trả ra:
            Mật khẩu được tạo với các tiêu chí đã chọn được đảm bảo.
        """
        # Xây dựng charset cho mỗi nhóm ký tự
        groups = []
        if use_lowercase:
            groups.append(string.ascii_lowercase)
        if use_uppercase:
            groups.append(string.ascii_uppercase)
        if use_digits:
            groups.append(string.digits)
        if use_symbols:
            groups.append(string.punctuation)

        # Mặc định khi không có nhóm nào được chọn
        if not groups:
            groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]

        # Đảm bảo độ dài đủ dài tối thiểu cho những nhóm được chọn
        min_length = max(len(groups), PasswordUtils.GENERATOR_MIN_LENGTH)
        if length < min_length:
            length = min_length

        # Bắt đầu với 1 ký tự từ mỗi nhóm để đảm bảo sự đa dạng
        password_chars = []
        for group in groups:
            password_chars.append(secrets.choice(group))

        # Điền phần còn lại với những ký tự ngẫu nhiên từ mỗi nhóm
        all_chars = ''.join(groups)
        remaining_length = length - len(password_chars)
        for _ in range(remaining_length):
            password_chars.append(secrets.choice(all_chars))

        # Trộn để tránh có khuôn mẫu
        secrets.SystemRandom().shuffle(password_chars)

        return ''.join(password_chars)

    @staticmethod
    def generate_passphrase(word_count: int = 5, separator: str = " ") -> str:
        """Tạo một cụm mật khẩu ngẫu nhiên từ một danh sách các từ có sẵn.

        Chỉ dùng những từ tiếng Anh thường gặp từ 4-8 chữ cái để tạo
        một cụm mật khẩu thỏa mãn chính sách 14 ký tự tối thiểu mặc định.
        
        ``word_count`` được cố định tối thiểu là 3 cho tính bảo mật.
        """

        words = [
            "apple", "baker", "brave", "canal", "charm", "cloud", "coral",
            "dance", "delta", "eagle", "ember", "flame", "frost", "globe",
            "grain", "haven", "horse", "ivory", "joker", "karma", "latch",
            "light", "lunar", "maple", "marsh", "noble", "ocean", "olive",
            "panda", "pearl", "pixel", "plumb", "quest", "raven", "ridge",
            "robin", "rover", "solar", "spark", "stone", "storm", "swift",
            "thorn", "tiger", "tower", "trail", "unity", "vapor", "vivid",
            "waltz", "whale", "zesty", "jump", "over", "pencil", "fighter",
            "house", "internal", "orange", "simple", "hard", "fire",
            "furious", "anger", "marvel", "burner", "holes"
        ]
        if word_count < 3:
            word_count = 3
        chosen = [secrets.choice(words) for _ in range(word_count)]
        return separator.join(chosen)

    @staticmethod
    def calculate_entropy(password: str) -> float:
        if not password:
            return 0.0

        charset_size = 0
        if any(c.islower() for c in password):
            charset_size += 26
        if any(c.isupper() for c in password):
            charset_size += 26
        if any(c.isdigit() for c in password):
            charset_size += 10
        if any(c in string.punctuation for c in password):
            charset_size += len(string.punctuation) # 32
        if any(c == ' ' for c in password):
            charset_size += 1
        # Tính các ký tự Unicode không thuộc ASCII là mở rộng tập ký tự 
        if any(ord(c) > 127 for c in password):
            charset_size += PasswordUtils._UNICODE_CHARSET_BONUS

        if charset_size == 0:
            return 0.0

        # Trừ điểm password có nhiều ký tự lặp lại
        unique_chars = len(set(password))
        uniqueness_ratio = unique_chars / len(password) if password else 0
        raw_entropy = len(password) * math.log2(charset_size)
        
        if uniqueness_ratio < 0.5:
            raw_entropy *= uniqueness_ratio * 1.5
        return raw_entropy

    @staticmethod
    def get_password_strength(password: str) -> str:
        if len(password) < PasswordUtils.MIN_LENGTH:
            return "Very Weak"

        entropy = PasswordUtils.calculate_entropy(password)

        if entropy < 28:
            return "Very Weak"
        elif entropy < 36:
            return "Weak"
        elif entropy < 60:
            return "Moderate"
        elif entropy < 128:
            return "Strong"
        else:
            return "Very Strong"

    @staticmethod
    def validate_password_complexity(password: str) -> tuple[bool, str]:
        """
        Kiểm tra độ phức tạp của mật khẩu

        Policy:
        - Tối thiểu 10 ký tự
        - Dấu cách hoặc Unicode được phép, cụm mật khẩu được khuyến khích
        - 14+ characters: no character-class requirement
        - Mật khẩu ngắn hơn 14 ký tự cần ít nhất 2 nhóm ký tự trong: chữ thường, chữ hoa, chữ số, ký tự đặc biệt.
        - Không có nhiều hơn 3 ký tự lặp lại.
        - Không chứa các mẫu tăng/giảm dần đơn giản
        - Entropy tối thiểu bằng 30

        Đối số:
            password: Mật khẩu cần kiểm tra

        Returns:
            - Tính hợp lệ và thông điệp
        """
        if len(password) < PasswordUtils.MIN_LENGTH:
            return False, f"Password must be at least {PasswordUtils.MIN_LENGTH} characters long"

        has_lowercase = any(c.islower() for c in password)
        has_uppercase = any(c.isupper() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_symbol = any(
            c in string.punctuation or (not c.isalnum() and not c.isspace() and ord(c) <= 127)
            for c in password
        )

        if len(password) < PasswordUtils.RECOMMENDED_LENGTH:
            # Mật khẩu ngắn cần ít nhất hai nhóm ký tự
            groups_present = sum([has_lowercase, has_uppercase, has_digit, has_symbol])
            if groups_present < 2:
                return False, (
                    "Passwords shorter than 14 characters need at least "
                    "2 of: lowercase, uppercase, digits, symbols"
                )

        for i in range(len(password) - 3):
            if password[i] == password[i+1] == password[i+2] == password[i+3]:
                return False, "Password contains too many repeated characters"

        # Kiểm tra mật khẩu tăng (1234), (abcd)
        for i in range(len(password) - 3):
            chars = [ord(password[i+j]) for j in range(4)]
            if chars == list(range(chars[0], chars[0] + 4)) or \
               chars == list(range(chars[0], chars[0] - 4, -1)):
                return False, "Password contains simple sequential patterns"

        entropy = PasswordUtils.calculate_entropy(password)
        if entropy < 30:
            return False, "Password is too weak (low entropy)"

        return True, "Password meets complexity requirements"