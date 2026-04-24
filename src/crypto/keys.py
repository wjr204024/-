"""
密码学模块 - 椭圆曲线数字签名实现
===========================================

本模块实现了基于椭圆曲线的非对称加密和数字签名功能，是区块链系统安全认证的核心组件。

【非对称加密原理详解 - 对应毕设论文"安全认证"章节】
=====================================================

1. 什么是非对称加密？
   非对称加密（也称公钥加密）使用一对数学相关的密钥：公钥和私钥。
   - 私钥（Private Key）：必须严格保密，只有所有者知道
   - 公钥（Public Key）：可以公开分发给任何人
   
   这两个密钥的特点是：用私钥加密的数据只能用对应的公钥解密，反之亦然。
   这种特性使得非对称加密可以同时实现"加密"和"签名"两种功能。

2. 椭圆曲线加密（ECC - Elliptic Curve Cryptography）
   本系统采用 SECP256k1 椭圆曲线，这是比特币和以太坊使用的同款曲线。
   
   椭圆曲线的数学表达式：y² = x³ + ax + b (mod p)
   SECP256k1 的参数：a=0, b=7，即 y² = x³ + 7
   
   为什么选择椭圆曲线？
   - 相比 RSA，ECC 用更短的密钥长度实现相同的安全级别
   - 256位的ECC密钥 ≈ 3072位的RSA密钥（安全性相当）
   - 计算速度更快，存储空间更小，非常适合区块链场景

3. 数字签名的工作原理
   签名过程（使用私钥）：
   (1) 对原始消息进行哈希运算，得到消息摘要
   (2) 使用私钥对摘要进行椭圆曲线运算，生成签名
   
   验证过程（使用公钥）：
   (1) 对收到的消息进行相同的哈希运算
   (2) 使用公钥、签名和新计算的哈希值进行椭圆曲线验证
   (3) 如果验证通过，说明消息确实由私钥持有者发出且未被篡改

4. 在区块链中的应用
   - 用户身份认证：每个用户拥有唯一的公私钥对，公钥即为用户地址
   - 交易签名：用户用私钥对交易签名，证明交易确实由本人发起
   - 数据完整性：任何对已签名数据的修改都会导致签名验证失败

作者：毕设项目
版本：1.0
"""

from ecdsa import SigningKey, VerifyingKey, SECP256k1, BadSignatureError
import hashlib


def generate_keys() -> tuple[str, str]:
    """
    生成 SECP256k1 椭圆曲线密钥对
    
    【算法说明】
    1. 随机生成一个256位的私钥（本质是一个大整数）
    2. 通过椭圆曲线点乘运算，从私钥推导出公钥
    3. 公钥是椭圆曲线上的一个点(x, y)，由私钥乘以基点G得到
    
    【安全性保证】
    - 从公钥反推私钥在计算上是不可行的（椭圆曲线离散对数问题）
    - 私钥的可能数量约为 2^256，暴力破解在宇宙年龄内无法完成
    
    Returns:
        tuple[str, str]: (私钥的十六进制字符串, 公钥的十六进制字符串)
        
    Example:
        >>> private_key, public_key = generate_keys()
        >>> print(f"私钥长度: {len(private_key)} 字符")  # 64字符 = 256位
        >>> print(f"公钥长度: {len(public_key)} 字符")   # 128字符 = 512位（包含x和y坐标）
    """
    # 生成私钥：使用密码学安全的随机数生成器
    # SECP256k1 是比特币和以太坊采用的椭圆曲线标准
    private_key = SigningKey.generate(curve=SECP256k1)
    
    # 从私钥推导公钥：公钥 = 私钥 × G（G是椭圆曲线的基点）
    public_key = private_key.get_verifying_key()
    
    # 将密钥转换为十六进制字符串格式，便于存储和传输
    private_key_hex = private_key.to_string().hex()
    public_key_hex = public_key.to_string().hex()
    
    return private_key_hex, public_key_hex


def sign_message(private_key_hex: str, message: str) -> str:
    """
    使用私钥对消息进行数字签名
    
    【签名过程详解】
    1. 将消息转换为字节流
    2. 对消息进行 SHA-256 哈希运算，得到固定长度的摘要
    3. 使用 ECDSA 算法，用私钥对摘要进行签名
    4. 签名结果包含两个值 (r, s)，合并为一个字节序列
    
    【为什么要先哈希？】
    - 椭圆曲线签名只能处理固定长度的数据
    - 哈希函数可以将任意长度的消息压缩为256位
    - 相同消息的哈希值总是相同，保证签名的一致性
    
    Args:
        private_key_hex: 私钥的十六进制字符串（64字符）
        message: 要签名的原始消息（任意字符串）
        
    Returns:
        str: 签名的十六进制字符串
        
    Raises:
        ValueError: 如果私钥格式不正确
        
    Example:
        >>> signature = sign_message(private_key, "转账100元给张三")
        >>> print(f"签名: {signature[:32]}...")  # 显示前32个字符
    """
    # 从十六进制字符串恢复私钥对象
    private_key_bytes = bytes.fromhex(private_key_hex)
    private_key = SigningKey.from_string(private_key_bytes, curve=SECP256k1)
    
    # 将消息编码为UTF-8字节流，支持中文等多字节字符
    message_bytes = message.encode('utf-8')
    
    # 对消息进行签名
    # hashfunc=hashlib.sha256 指定使用 SHA-256 作为哈希函数
    # 签名内部会先计算 SHA-256(message)，然后对哈希值进行 ECDSA 签名
    signature = private_key.sign(message_bytes, hashfunc=hashlib.sha256)
    
    # 返回签名的十六进制表示
    return signature.hex()


def verify_signature(public_key_hex: str, message: str, signature_hex: str) -> bool:
    """
    使用公钥验证数字签名的有效性
    
    【验证过程详解】
    1. 对收到的消息进行相同的 SHA-256 哈希运算
    2. 使用 ECDSA 验证算法，结合公钥、签名和哈希值进行数学验证
    3. 验证通过的条件：
       - 消息未被篡改（哈希值匹配）
       - 签名确实由对应私钥生成（数学关系成立）
    
    【安全意义】
    - 如果返回 True：可以确信消息来自私钥持有者，且内容未被修改
    - 如果返回 False：消息可能被篡改，或签名不是由声称的发送者生成
    
    Args:
        public_key_hex: 公钥的十六进制字符串（128字符）
        message: 原始消息内容
        signature_hex: 签名的十六进制字符串
        
    Returns:
        bool: True表示签名有效，False表示签名无效
        
    Example:
        >>> is_valid = verify_signature(public_key, "转账100元给张三", signature)
        >>> if is_valid:
        ...     print("签名验证通过，交易合法！")
        ... else:
        ...     print("警告：签名验证失败，可能存在篡改！")
    """
    try:
        # 从十六进制字符串恢复公钥对象
        public_key_bytes = bytes.fromhex(public_key_hex)
        public_key = VerifyingKey.from_string(public_key_bytes, curve=SECP256k1)
        
        # 恢复签名字节流
        signature_bytes = bytes.fromhex(signature_hex)
        
        # 将消息编码为UTF-8字节流
        message_bytes = message.encode('utf-8')
        
        # 执行签名验证
        # 内部过程：
        # 1. 计算 SHA-256(message_bytes)
        # 2. 使用公钥和签名进行椭圆曲线验证运算
        # 3. 如果数学关系成立，返回 True
        public_key.verify(signature_bytes, message_bytes, hashfunc=hashlib.sha256)
        
        return True
        
    except BadSignatureError:
        # 签名验证失败：签名与消息/公钥不匹配
        return False
    except Exception as e:
        # 其他错误（如格式错误）也视为验证失败
        print(f"签名验证过程出错: {e}")
        return False


# ==================== 模块测试代码 ====================
if __name__ == "__main__":
    print("=" * 60)
    print("椭圆曲线数字签名演示")
    print("=" * 60)
    
    # 1. 生成密钥对
    print("\n【步骤1】生成密钥对...")
    private_key, public_key = generate_keys()
    print(f"私钥 (保密): {private_key[:16]}...{private_key[-16:]}")
    print(f"公钥 (公开): {public_key[:16]}...{public_key[-16:]}")
    
    # 2. 签名消息
    print("\n【步骤2】对消息进行签名...")
    message = "用户A向用户B转账100积分"
    signature = sign_message(private_key, message)
    print(f"原始消息: {message}")
    print(f"数字签名: {signature[:32]}...")
    
    # 3. 验证签名
    print("\n【步骤3】验证签名...")
    is_valid = verify_signature(public_key, message, signature)
    print(f"验证结果: {'[OK] 签名有效' if is_valid else '[FAIL] 签名无效'}")
    
    # 4. 演示篡改检测
    print("\n【步骤4】演示篡改检测...")
    tampered_message = "用户A向用户B转账1000积分"  # 金额被篡改
    is_valid_tampered = verify_signature(public_key, tampered_message, signature)
    print(f"篡改后消息: {tampered_message}")
    print(f"验证结果: {'[OK] 签名有效' if is_valid_tampered else '[FAIL] 签名无效 - 检测到篡改！'}")
    
    print("\n" + "=" * 60)
    print("演示完成！")
    print("=" * 60)
