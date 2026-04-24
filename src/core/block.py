"""
区块结构模块
============

本模块定义了区块链中"区块"的数据结构和相关操作。

【区块结构详解 - 对应毕设论文"区块链数据结构"章节】
===================================================

1. 什么是区块？
   区块是区块链的基本单元，类似于账本中的一页。
   每个区块包含：
   - 区块头（Block Header）：元数据，如时间戳、前区块哈希等
   - 区块体（Block Body）：实际的交易数据
   
2. 区块的核心属性
   
   +------------------+----------------------------------------+
   | 属性             | 说明                                   |
   +------------------+----------------------------------------+
   | index            | 区块在链中的位置（从0开始）            |
   | timestamp        | 区块创建时间戳                         |
   | transactions     | 交易列表（区块体）                     |
   | previous_hash    | 前一个区块的哈希值（链接作用）         |
   | merkle_root      | 交易的 Merkle Root（完整性保证）       |
   | nonce            | 工作量证明的随机数                     |
   | hash             | 本区块的哈希值                         |
   +------------------+----------------------------------------+

3. 区块哈希的计算
   区块哈希 = SHA256(index + timestamp + previous_hash + merkle_root + nonce)
   
   注意：merkle_root 纳入哈希计算是关键！
   - 如果任何交易被修改，merkle_root 会改变
   - merkle_root 改变导致区块哈希改变
   - 区块哈希改变导致后续所有区块的 previous_hash 失效
   - 这就是区块链"不可篡改"的核心原理

4. 创世区块（Genesis Block）
   区块链的第一个区块，没有前驱区块。
   - index = 0
   - previous_hash = "0" * 64（64个0）
   - 通常包含特殊的初始化信息

作者：毕设项目
版本：1.0
"""

import hashlib
import json
import time
from typing import List, Dict, Any, Optional

# 导入 Merkle Tree 计算函数
from src.core.merkle import compute_merkle_root


class Block:
    """
    区块类 - 区块链的基本数据单元
    
    【安全设计】
    - merkle_root 确保交易数据完整性
    - previous_hash 确保区块顺序不可更改
    - hash 包含所有关键信息的"指纹"
    - nonce 用于工作量证明（PoW）
    
    【不可篡改原理】
    修改任何字段 -> 区块哈希改变 -> 与后续区块的 previous_hash 不匹配 -> 链断裂
    """
    
    def __init__(
        self,
        index: int,
        transactions: List[Dict[str, Any]],
        previous_hash: str,
        timestamp: Optional[float] = None,
        nonce: int = 0,
        hash: Optional[str] = None
    ):
        """
        初始化区块
        
        Args:
            index: 区块索引（在链中的位置，从0开始）
            transactions: 交易列表，每个交易是一个字典
            previous_hash: 前一个区块的哈希值
            timestamp: 时间戳（可选，默认当前时间）
            nonce: 工作量证明随机数（可选，默认0）
            hash: 区块哈希（可选，用于从存储恢复时传入）
        """
        self.index = index
        self.timestamp = timestamp if timestamp else time.time()
        self.transactions = transactions
        self.previous_hash = previous_hash
        self.nonce = nonce
        
        # 计算 Merkle Root
        # 将每个交易转换为 JSON 字符串，然后计算 Merkle Root
        tx_strings = [json.dumps(tx, sort_keys=True, ensure_ascii=False) 
                      for tx in transactions]
        self.merkle_root = compute_merkle_root(tx_strings)
        
        # 计算或恢复区块哈希
        if hash:
            # 从存储恢复时使用传入的哈希
            self.hash = hash
        else:
            # 新建区块时计算哈希
            self.hash = self.compute_hash()
    
    def compute_hash(self) -> str:
        """
        计算区块的哈希值
        
        【哈希内容】
        将以下字段组合后进行 SHA-256 哈希：
        - index: 确保区块位置不可改变
        - timestamp: 确保时间不可篡改
        - previous_hash: 确保链接关系不可断裂
        - merkle_root: 确保交易内容不可修改（关键！）
        - nonce: 工作量证明的结果
        
        【为什么 merkle_root 必须纳入计算？】
        假设不包含 merkle_root：
        - 攻击者可以随意修改交易内容
        - 只要保持其他字段不变，区块哈希就不会改变
        - 这将导致区块链的交易数据可以被篡改！
        
        包含 merkle_root 后：
        - 修改任何交易 -> merkle_root 改变 -> 区块哈希改变
        - 攻击者必须重新计算 nonce（工作量证明）
        - 还必须修改后续所有区块，计算上不可行
        
        Returns:
            str: 64字符的十六进制哈希字符串
        """
        # 组合所有需要哈希的字段
        block_content = (
            str(self.index) +
            str(self.timestamp) +
            self.previous_hash +
            self.merkle_root +  # 关键：包含 Merkle Root
            str(self.nonce)
        )
        
        # 计算 SHA-256 哈希
        return hashlib.sha256(block_content.encode('utf-8')).hexdigest()
    
    def to_dict(self) -> Dict[str, Any]:
        """
        将区块转换为字典格式（用于 JSON 序列化）
        
        Returns:
            dict: 包含所有区块属性的字典
        """
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "transactions": self.transactions,
            "previous_hash": self.previous_hash,
            "merkle_root": self.merkle_root,
            "nonce": self.nonce,
            "hash": self.hash
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'Block':
        """
        从字典创建区块实例（用于从 JSON 恢复）
        
        Args:
            data: 区块数据字典
            
        Returns:
            Block: 区块实例
        """
        block = cls(
            index=data["index"],
            transactions=data["transactions"],
            previous_hash=data["previous_hash"],
            timestamp=data["timestamp"],
            nonce=data["nonce"],
            hash=data["hash"]
        )
        # 恢复时直接使用存储的 merkle_root，而不是重新计算
        # 这样可以在验证时检测是否被篡改
        block.merkle_root = data["merkle_root"]
        return block
    
    def verify_merkle_root(self) -> bool:
        """
        验证区块的 Merkle Root 是否正确
        
        用于检测交易数据是否被篡改。
        
        Returns:
            bool: True 表示 Merkle Root 正确，交易未被篡改
        """
        # 重新计算交易的 Merkle Root
        tx_strings = [json.dumps(tx, sort_keys=True, ensure_ascii=False) 
                      for tx in self.transactions]
        computed_root = compute_merkle_root(tx_strings)
        
        # 与存储的 Merkle Root 对比
        return self.merkle_root == computed_root
    
    def verify_hash(self) -> bool:
        """
        验证区块哈希是否正确
        
        Returns:
            bool: True 表示哈希正确，区块头未被篡改
        """
        return self.hash == self.compute_hash()
    
    def __str__(self) -> str:
        """区块的字符串表示"""
        return (
            f"Block #{self.index}\n"
            f"  Timestamp: {time.ctime(self.timestamp)}\n"
            f"  Transactions: {len(self.transactions)} 笔\n"
            f"  Previous Hash: {self.previous_hash[:16]}...\n"
            f"  Merkle Root: {self.merkle_root[:16]}...\n"
            f"  Nonce: {self.nonce}\n"
            f"  Hash: {self.hash[:16]}..."
        )
    
    def __repr__(self) -> str:
        return f"Block(index={self.index}, hash={self.hash[:8]}...)"


def create_genesis_block() -> Block:
    """
    创建创世区块（区块链的第一个区块）
    
    【创世区块特点】
    - index = 0（第一个区块）
    - previous_hash = "0" * 64（没有前驱，使用64个0）
    - transactions = 包含系统初始化信息
    
    Returns:
        Block: 创世区块
    """
    genesis_transaction = {
        "type": "genesis",
        "message": "LabChain System Genesis Block - 区块链实验室管理系统创世区块",
        "version": "1.0",
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S")
    }
    
    return Block(
        index=0,
        transactions=[genesis_transaction],
        previous_hash="0" * 64  # 64个0，表示没有前驱区块
    )


# ==================== 模块测试代码 ====================
if __name__ == "__main__":
    print("区块结构模块测试")
    print("=" * 60)
    
    # 测试 1：创建创世区块
    print("\n【测试1】创建创世区块")
    genesis = create_genesis_block()
    print(genesis)
    
    # 测试 2：创建普通区块
    print("\n【测试2】创建普通区块")
    transactions = [
        {"type": "borrow", "user": "张三", "device": "示波器#001"},
        {"type": "return", "user": "李四", "device": "万用表#002"},
    ]
    
    block1 = Block(
        index=1,
        transactions=transactions,
        previous_hash=genesis.hash
    )
    print(block1)
    
    # 测试 3：验证功能
    print("\n【测试3】完整性验证")
    print(f"Merkle Root 验证: {block1.verify_merkle_root()}")
    print(f"区块哈希验证: {block1.verify_hash()}")
    
    # 测试 4：篡改检测
    print("\n【测试4】篡改检测演示")
    # 篡改一笔交易
    block1.transactions[0]["device"] = "示波器#999"
    print(f"篡改后 Merkle Root 验证: {block1.verify_merkle_root()}")
    print("结论: 篡改任何交易都会被检测到！")
    
    # 测试 5：序列化与反序列化
    print("\n【测试5】JSON 序列化")
    block_dict = genesis.to_dict()
    print(f"序列化结果: {json.dumps(block_dict, indent=2, ensure_ascii=False)[:200]}...")
    
    restored_block = Block.from_dict(block_dict)
    print(f"反序列化成功: {restored_block.hash == genesis.hash}")
