"""
区块链管理模块
==============

本模块实现了区块链的核心管理功能，包括挖矿、交易验证、链完整性校验和持久化存储。

【区块链核心机制 - 对应毕设论文"共识机制与安全性"章节】
======================================================

1. 工作量证明（Proof of Work, PoW）
   PoW 是比特币采用的共识机制，通过计算难题来达成共识。
   
   原理：
   - 矿工需要找到一个 nonce 值，使得区块哈希满足特定条件
   - 本系统的条件：哈希值必须以 "0000" 开头（难度为4）
   - 找到正确的 nonce 需要大量尝试（平均 16^4 = 65536 次）
   - 验证却只需一次哈希计算
   
   安全保证：
   - 攻击者要篡改历史区块，必须重新计算该区块及后续所有区块的 PoW
   - 随着链的增长，篡改成本呈指数级增加
   - 这就是"51%攻击"需要掌握多数算力的原因

2. 交易签名验证
   每笔交易必须包含发送者的数字签名，系统验证：
   - 签名是否由声称的发送者生成（身份认证）
   - 交易内容是否被修改（完整性保护）
   
   只有签名验证通过的交易才能进入交易池，最终被打包进区块。

3. 链完整性校验
   验证整条链的有效性：
   - 每个区块的 previous_hash 是否指向前一个区块的 hash
   - 每个区块的 hash 是否正确计算
   - 每个区块的 merkle_root 是否与交易内容匹配
   - 每个区块的 hash 是否满足 PoW 难度要求

4. 持久化存储
   使用 JSON 文件存储区块链数据：
   - 优点：人类可读，便于调试和审计
   - 缺点：大规模数据时性能较差（生产环境应使用数据库）

作者：毕设项目
版本：1.0
"""

import json
import time
from typing import List, Dict, Any, Optional
from pathlib import Path

from src.core.block import Block, create_genesis_block
from src.core.merkle import compute_merkle_root
from src.crypto.keys import verify_signature
from src.utils.paths import get_blockchain_file


class Blockchain:
    """
    区块链类 - 管理整条区块链的核心类
    
    【核心功能】
    - add_transaction(): 添加经过签名验证的交易
    - mine_pending_transactions(): 挖矿打包交易
    - is_chain_valid(): 验证链完整性
    - save_chain() / load_chain(): 持久化存储
    """
    
    # PoW 难度：哈希值必须以多少个0开头
    # 4个0意味着平均需要尝试 16^4 = 65536 次
    DIFFICULTY = 4
    DIFFICULTY_TARGET = "0" * DIFFICULTY  # "0000"
    
    def __init__(self):
        """
        初始化区块链
        
        创建空的交易池和区块链列表。
        如果是新链，会创建创世区块。
        """
        self.chain: List[Block] = []  # 区块链
        self.pending_transactions: List[Dict[str, Any]] = []  # 待打包的交易池
        
        # 尝试从文件加载已有链
        if not self.load_chain():
            # 没有已存在的链，创建创世区块
            genesis = create_genesis_block()
            # 对创世区块执行 PoW
            self._proof_of_work(genesis)
            self.chain.append(genesis)
            print("[Blockchain] 创建了新的区块链，创世区块已生成")
    
    def _proof_of_work(self, block: Block) -> None:
        """
        执行工作量证明（挖矿核心算法）
        
        【PoW 算法流程】
        1. 设置初始 nonce = 0
        2. 计算区块哈希
        3. 检查哈希是否以 "0000" 开头
        4. 如果不满足，nonce += 1，回到步骤2
        5. 找到满足条件的 nonce 后，更新区块的 nonce 和 hash
        
        【为什么这能保证安全？】
        - SHA-256 的输出是均匀分布的
        - 找到以 "0000" 开头的哈希，概率约为 1/65536
        - 没有捷径，只能暴力尝试
        - 攻击者要修改历史，必须重做所有后续区块的 PoW
        
        Args:
            block: 需要进行 PoW 的区块
        """
        block.nonce = 0
        block.hash = block.compute_hash()
        
        # 持续尝试，直到找到满足条件的 nonce
        attempts = 0
        start_time = time.time()
        
        while not block.hash.startswith(self.DIFFICULTY_TARGET):
            block.nonce += 1
            block.hash = block.compute_hash()
            attempts += 1
        
        elapsed = time.time() - start_time
        print(f"[PoW] 挖矿成功！尝试次数: {attempts}, 耗时: {elapsed:.2f}秒")
        print(f"[PoW] Nonce: {block.nonce}, Hash: {block.hash[:24]}...")
    
    def add_transaction(
        self, 
        sender_pubkey: str, 
        data: Dict[str, Any], 
        signature: str
    ) -> bool:
        """
        添加新交易到交易池（需验证签名）
        
        【安全校验流程】
        1. 将交易数据转换为 JSON 字符串（作为签名验证的消息）
        2. 调用 verify_signature() 验证签名
        3. 签名有效 -> 交易加入池
        4. 签名无效 -> 拒绝交易
        
        【为什么必须验证签名？】
        - 防止身份伪造：确保交易确实由声称的发送者发起
        - 防止数据篡改：签名与交易内容绑定，修改内容会使签名失效
        - 不可否认性：发送者无法否认自己发起的交易
        
        Args:
            sender_pubkey: 发送者的公钥（十六进制字符串）
            data: 交易数据字典，如 {"type": "borrow", "device": "设备A"}
            signature: 对交易数据的数字签名
            
        Returns:
            bool: True 表示交易添加成功，False 表示签名验证失败
            
        Example:
            >>> # 用户发起借用设备的交易
            >>> tx_data = {"type": "borrow", "device_id": "001", "user": "张三"}
            >>> signature = sign_message(private_key, json.dumps(tx_data))
            >>> success = blockchain.add_transaction(public_key, tx_data, signature)
        """
        # 将交易数据转换为 JSON 字符串（与签名时使用相同的格式）
        message = json.dumps(data, sort_keys=True, ensure_ascii=False)
        
        # 验证签名
        if not verify_signature(sender_pubkey, message, signature):
            print(f"[Transaction] 拒绝交易：签名验证失败")
            print(f"  发送者公钥: {sender_pubkey[:16]}...")
            return False
        
        # 签名有效，构建完整交易记录
        transaction = {
            "sender": sender_pubkey,
            "data": data,
            "signature": signature,
            "timestamp": time.time()
        }
        
        self.pending_transactions.append(transaction)
        print(f"[Transaction] 交易已加入池，当前池大小: {len(self.pending_transactions)}")
        return True
    
    def add_system_transaction(self, data: Dict[str, Any]) -> None:
        """
        添加系统交易（无需签名，用于系统操作记录）
        
        Args:
            data: 交易数据
        """
        transaction = {
            "sender": "SYSTEM",
            "data": data,
            "signature": "SYSTEM_GENERATED",
            "timestamp": time.time()
        }
        self.pending_transactions.append(transaction)
    
    def mine_pending_transactions(self) -> Optional[Block]:
        """
        挖矿：将待处理交易打包成新区块
        
        【挖矿流程】
        1. 检查交易池是否有待打包交易
        2. 创建新区块，包含所有待处理交易
        3. 执行工作量证明
        4. 将新区块添加到链上
        5. 清空交易池
        
        Returns:
            Block: 新创建的区块，如果交易池为空则返回 None
        """
        if not self.pending_transactions:
            print("[Mining] 交易池为空，无需挖矿")
            return None
        
        print(f"[Mining] 开始挖矿，打包 {len(self.pending_transactions)} 笔交易...")
        
        # 获取最新区块
        last_block = self.chain[-1]
        
        # 创建新区块
        new_block = Block(
            index=len(self.chain),
            transactions=self.pending_transactions.copy(),
            previous_hash=last_block.hash
        )
        
        # 执行工作量证明
        self._proof_of_work(new_block)
        
        # 添加到链上
        self.chain.append(new_block)
        
        # 清空交易池
        self.pending_transactions = []
        
        print(f"[Mining] 新区块已添加，链长度: {len(self.chain)}")
        
        # 自动保存
        self.save_chain()
        
        return new_block
    
    def is_chain_valid(self) -> tuple[bool, str]:
        """
        验证整条区块链的完整性
        
        【验证项目】
        1. 创世区块验证
           - previous_hash 应为 64 个 0
           
        2. 每个区块的验证
           - previous_hash 是否正确指向前一个区块
           - 区块哈希是否正确计算
           - Merkle Root 是否与交易内容匹配
           - 哈希是否满足 PoW 难度要求
        
        Returns:
            tuple[bool, str]: (是否有效, 错误信息或"验证通过")
            
        Example:
            >>> is_valid, message = blockchain.is_chain_valid()
            >>> if is_valid:
            ...     print("区块链完整性验证通过")
            ... else:
            ...     print(f"验证失败: {message}")
        """
        if not self.chain:
            return False, "区块链为空"
        
        # 验证创世区块
        genesis = self.chain[0]
        if genesis.previous_hash != "0" * 64:
            return False, f"创世区块的 previous_hash 不正确"
        
        # 逐个验证后续区块
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i - 1]
            
            # 检查 1: previous_hash 链接是否正确
            if current.previous_hash != previous.hash:
                return False, f"区块 #{i} 的 previous_hash 与前一区块不匹配"
            
            # 检查 2: 区块哈希是否正确
            if not current.verify_hash():
                return False, f"区块 #{i} 的哈希计算不正确"
            
            # 检查 3: Merkle Root 是否正确（交易未被篡改）
            if not current.verify_merkle_root():
                return False, f"区块 #{i} 的 Merkle Root 不匹配，交易可能被篡改"
            
            # 检查 4: PoW 难度是否满足
            if not current.hash.startswith(self.DIFFICULTY_TARGET):
                return False, f"区块 #{i} 的哈希不满足 PoW 难度要求"
        
        return True, "验证通过"
    
    def save_chain(self) -> bool:
        """
        将区块链保存到 JSON 文件
        
        【存储格式】
        {
            "metadata": { ... },
            "chain": [ block1, block2, ... ]
        }
        
        Returns:
            bool: 保存是否成功
        """
        try:
            blockchain_file = get_blockchain_file()
            
            # 确保目录存在
            blockchain_file.parent.mkdir(parents=True, exist_ok=True)
            
            # 构建存储数据
            data = {
                "metadata": {
                    "version": "1.0",
                    "difficulty": self.DIFFICULTY,
                    "saved_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "block_count": len(self.chain)
                },
                "chain": [block.to_dict() for block in self.chain]
            }
            
            # 写入文件
            with open(blockchain_file, 'w', encoding='utf-8') as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            
            print(f"[Storage] 区块链已保存到: {blockchain_file}")
            return True
            
        except Exception as e:
            print(f"[Storage] 保存失败: {e}")
            return False
    
    def load_chain(self) -> bool:
        """
        从 JSON 文件加载区块链
        
        Returns:
            bool: 加载是否成功
        """
        try:
            blockchain_file = get_blockchain_file()
            
            if not blockchain_file.exists():
                print(f"[Storage] 区块链文件不存在: {blockchain_file}")
                return False
            
            # 读取文件
            with open(blockchain_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            # 恢复区块链
            self.chain = [Block.from_dict(block_data) 
                          for block_data in data["chain"]]
            
            # 验证加载的链
            is_valid, message = self.is_chain_valid()
            if not is_valid:
                print(f"[Storage] 加载的区块链验证失败: {message}")
                self.chain = []
                return False
            
            print(f"[Storage] 区块链已从文件加载，共 {len(self.chain)} 个区块")
            return True
            
        except Exception as e:
            print(f"[Storage] 加载失败: {e}")
            return False
    
    def get_latest_block(self) -> Block:
        """获取最新区块"""
        return self.chain[-1]
    
    def get_block_by_index(self, index: int) -> Optional[Block]:
        """根据索引获取区块"""
        if 0 <= index < len(self.chain):
            return self.chain[index]
        return None
    
    def get_chain_length(self) -> int:
        """获取链长度"""
        return len(self.chain)
    
    def get_all_transactions(self) -> List[Dict[str, Any]]:
        """获取所有已确认的交易"""
        transactions = []
        for block in self.chain:
            transactions.extend(block.transactions)
        return transactions
    
    def get_transactions_by_sender(self, sender_pubkey: str) -> List[Dict[str, Any]]:
        """获取特定发送者的所有交易"""
        transactions = []
        for block in self.chain:
            for tx in block.transactions:
                if tx.get("sender") == sender_pubkey:
                    transactions.append(tx)
        return transactions
    
    def __str__(self) -> str:
        """区块链的字符串表示"""
        lines = [
            "=" * 60,
            "区块链状态",
            "=" * 60,
            f"链长度: {len(self.chain)} 个区块",
            f"待处理交易: {len(self.pending_transactions)} 笔",
            f"PoW 难度: {self.DIFFICULTY} (以 '{self.DIFFICULTY_TARGET}' 开头)",
            "",
            "区块列表:",
        ]
        
        for block in self.chain:
            lines.append(f"  #{block.index}: {block.hash[:24]}... "
                        f"({len(block.transactions)} 笔交易)")
        
        return "\n".join(lines)


# ==================== 模块测试代码 ====================
if __name__ == "__main__":
    import sys
    from pathlib import Path
    # 添加项目根目录到 sys.path
    sys.path.insert(0, str(Path(__file__).parent.parent.parent))
    
    from src.crypto.keys import generate_keys, sign_message
    
    print("区块链管理模块测试")
    print("=" * 60)
    
    # 删除已有的区块链文件，从头开始测试
    blockchain_file = get_blockchain_file()
    if blockchain_file.exists():
        blockchain_file.unlink()
        print("[Test] 已删除旧的区块链文件")
    
    # 测试 1: 创建区块链
    print("\n【测试1】创建区块链...")
    bc = Blockchain()
    print(bc)
    
    # 测试 2: 生成用户密钥并添加交易
    print("\n【测试2】添加带签名的交易...")
    private_key, public_key = generate_keys()
    print(f"用户公钥: {public_key[:24]}...")
    
    # 创建并签名交易
    tx_data = {
        "type": "borrow",
        "device": "示波器#001",
        "user_name": "张三",
        "purpose": "电路实验"
    }
    message = json.dumps(tx_data, sort_keys=True, ensure_ascii=False)
    signature = sign_message(private_key, message)
    
    success = bc.add_transaction(public_key, tx_data, signature)
    print(f"交易添加结果: {'成功' if success else '失败'}")
    
    # 测试 3: 添加无效签名的交易
    print("\n【测试3】尝试添加无效签名的交易...")
    fake_signature = "a" * 128  # 伪造签名
    success = bc.add_transaction(public_key, tx_data, fake_signature)
    print(f"交易添加结果: {'成功' if success else '失败（预期）'}")
    
    # 测试 4: 挖矿
    print("\n【测试4】挖矿打包交易...")
    new_block = bc.mine_pending_transactions()
    if new_block:
        print(new_block)
    
    # 测试 5: 验证链完整性
    print("\n【测试5】验证链完整性...")
    is_valid, message = bc.is_chain_valid()
    print(f"验证结果: {message}")
    
    # 测试 6: 保存和加载
    print("\n【测试6】保存并重新加载...")
    bc.save_chain()
    
    bc2 = Blockchain()  # 新实例会自动加载
    print(bc2)
    
    print("\n" + "=" * 60)
    print("所有测试完成！")
    print("=" * 60)
