"""
Merkle 树实现模块
==================

本模块实现了 Merkle Tree（默克尔树）的核心算法，用于高效验证区块链中交易数据的完整性。

【Merkle Tree 原理详解 - 对应毕设论文"数据完整性验证"章节】
==========================================================

1. 什么是 Merkle Tree？
   Merkle Tree（默克尔树）是一种二叉树数据结构，由计算机科学家 Ralph Merkle 于1979年发明。
   它的核心思想是：通过层层哈希，将大量数据压缩为一个唯一的"根哈希值"（Merkle Root）。
   
   树的构建过程：
   - 叶子节点：每个交易数据的哈希值
   - 中间节点：两个子节点哈希值拼接后再哈希
   - 根节点：最终的 Merkle Root，代表所有交易的"指纹"

2. Merkle Root 如何确保数据不可篡改？（核心考点）
   ============================================
   
   原理：任何一笔交易的修改，都会导致 Merkle Root 完全改变。
   
   假设有4笔交易 [Tx1, Tx2, Tx3, Tx4]，构建过程如下：
   
                        Merkle Root
                       /            \
                   Hash12            Hash34
                  /      \          /      \
              Hash1    Hash2    Hash3    Hash4
                |        |        |        |
              Tx1      Tx2      Tx3      Tx4
   
   计算步骤：
   (1) Hash1 = SHA256(Tx1), Hash2 = SHA256(Tx2), ...
   (2) Hash12 = SHA256(Hash1 + Hash2)
   (3) Hash34 = SHA256(Hash3 + Hash4)
   (4) Merkle Root = SHA256(Hash12 + Hash34)
   
   篡改检测：
   - 如果 Tx2 被篡改为 Tx2'，则 Hash2 会变成 Hash2'
   - Hash2' 导致 Hash12 变为 Hash12'
   - Hash12' 导致 Merkle Root 变为完全不同的值
   - 与区块头中存储的原始 Merkle Root 对比，立即发现篡改！
   
   安全保证：
   - 雪崩效应：输入的微小变化导致输出完全不同
   - 不可逆性：无法通过 Merkle Root 反推原始交易
   - 抗碰撞性：几乎不可能找到两组不同交易产生相同的 Merkle Root

3. 为什么区块链使用 Merkle Tree？
   - 高效验证：只需 O(log n) 的哈希值即可验证某笔交易是否在区块中
   - 节省空间：轻节点只需存储 Merkle Root，不需要完整交易列表
   - 快速同步：可以快速定位数据差异的位置

4. 在本系统中的应用
   - 每个区块包含多笔交易（如实验记录、设备操作）
   - 区块的 merkle_root 字段保存所有交易的"指纹"
   - 验证链时，重新计算 merkle_root 与存储值对比
   - 任何交易被修改，区块验证都会失败

作者：毕设项目
版本：1.0
"""

import hashlib
from typing import List


def sha256_hash(data: str) -> str:
    """
    计算字符串的 SHA-256 哈希值
    
    SHA-256 特性：
    - 输出固定为 256 位（64个十六进制字符）
    - 雪崩效应：输入变化1位，输出变化约50%的位
    - 抗碰撞：找到两个不同输入产生相同输出是计算上不可行的
    
    Args:
        data: 要哈希的字符串数据
        
    Returns:
        str: 64字符的十六进制哈希值
    """
    return hashlib.sha256(data.encode('utf-8')).hexdigest()


def compute_merkle_root(transactions: List[str]) -> str:
    """
    计算交易列表的 Merkle Root
    
    【算法流程】
    1. 特殊情况处理：
       - 空列表：返回空字符串的哈希
       - 单个交易：直接返回该交易的哈希
    
    2. 递归构建：
       - 将所有交易哈希作为叶子节点
       - 两两配对，计算父节点哈希
       - 如果节点数为奇数，复制最后一个节点
       - 重复直到只剩一个节点（即 Merkle Root）
    
    Args:
        transactions: 交易数据列表，每个元素是交易的字符串表示
                      例如：["Tx1的JSON字符串", "Tx2的JSON字符串", ...]
                      
    Returns:
        str: Merkle Root 的十六进制哈希值（64字符）
        
    Example:
        >>> txs = ["张三借用设备A", "李四归还设备B", "王五添加实验记录"]
        >>> root = compute_merkle_root(txs)
        >>> print(f"Merkle Root: {root}")
        
    【时间复杂度】O(n)，其中 n 是交易数量
    【空间复杂度】O(n)，需要存储中间哈希值
    """
    # 特殊情况：空交易列表
    if not transactions:
        # 返回空字符串的哈希，表示"无交易"
        return sha256_hash("")
    
    # 特殊情况：只有一笔交易
    if len(transactions) == 1:
        return sha256_hash(transactions[0])
    
    # 第一层：计算所有交易的哈希值（叶子节点）
    # 每个交易数据 -> SHA256 -> 叶子节点哈希
    current_level = [sha256_hash(tx) for tx in transactions]
    
    # 逐层向上计算，直到只剩一个节点
    while len(current_level) > 1:
        next_level = []
        
        # 两两配对处理
        for i in range(0, len(current_level), 2):
            left = current_level[i]
            
            # 如果是奇数个节点，最后一个节点与自己配对
            # 这是 Merkle Tree 的标准处理方式（比特币也是这样做的）
            if i + 1 < len(current_level):
                right = current_level[i + 1]
            else:
                right = left  # 复制自己
            
            # 计算父节点：左子节点 + 右子节点 -> 哈希
            parent_hash = sha256_hash(left + right)
            next_level.append(parent_hash)
        
        # 进入上一层
        current_level = next_level
    
    # 最终只剩一个节点，即 Merkle Root
    return current_level[0]


def verify_transaction_in_tree(
    transaction: str, 
    merkle_root: str, 
    proof: List[tuple]
) -> bool:
    """
    使用 Merkle Proof 验证某笔交易是否在树中（SPV 验证）
    
    【SPV (Simplified Payment Verification) 原理】
    轻节点不需要下载完整区块链，只需：
    1. 获取区块头（包含 Merkle Root）
    2. 获取待验证交易的 Merkle Proof
    3. 本地计算并验证
    
    Merkle Proof 包含从叶子到根路径上的兄弟节点哈希值。
    
    Args:
        transaction: 待验证的交易数据
        merkle_root: 区块中存储的 Merkle Root
        proof: Merkle 证明，格式为 [(hash, position), ...]
               position: 'left' 或 'right'，表示兄弟节点的位置
               
    Returns:
        bool: True 表示交易确实在树中，False 表示不在或已被篡改
        
    Example:
        >>> # 验证"张三借用设备A"是否在区块中
        >>> is_valid = verify_transaction_in_tree(
        ...     "张三借用设备A",
        ...     block.merkle_root,
        ...     proof_from_full_node
        ... )
    """
    # 从交易哈希开始
    current_hash = sha256_hash(transaction)
    
    # 沿着路径向上计算
    for sibling_hash, position in proof:
        if position == 'left':
            # 兄弟在左边，当前在右边
            current_hash = sha256_hash(sibling_hash + current_hash)
        else:
            # 兄弟在右边，当前在左边
            current_hash = sha256_hash(current_hash + sibling_hash)
    
    # 最终哈希应该等于 Merkle Root
    return current_hash == merkle_root


# ==================== 可视化辅助函数 ====================

def visualize_merkle_tree(transactions: List[str]) -> str:
    """
    生成 Merkle Tree 的文本可视化（用于调试和教学）
    
    Args:
        transactions: 交易列表
        
    Returns:
        str: 树的文本表示
    """
    if not transactions:
        return "空树"
    
    lines = []
    lines.append("=" * 60)
    lines.append("Merkle Tree 可视化")
    lines.append("=" * 60)
    
    # 计算叶子层
    current_level = [sha256_hash(tx) for tx in transactions]
    level_num = 0
    
    lines.append(f"\n叶子层 (共 {len(transactions)} 笔交易):")
    for i, (tx, h) in enumerate(zip(transactions, current_level)):
        tx_preview = tx[:20] + "..." if len(tx) > 20 else tx
        lines.append(f"  [{i}] {tx_preview}")
        lines.append(f"      -> {h[:16]}...")
    
    # 逐层计算并显示
    while len(current_level) > 1:
        level_num += 1
        next_level = []
        
        lines.append(f"\n第 {level_num} 层 (共 {(len(current_level) + 1) // 2} 个节点):")
        
        for i in range(0, len(current_level), 2):
            left = current_level[i]
            right = current_level[i + 1] if i + 1 < len(current_level) else left
            parent = sha256_hash(left + right)
            next_level.append(parent)
            
            lines.append(f"  [{i//2}] {left[:8]}... + {right[:8]}...")
            lines.append(f"      -> {parent[:16]}...")
        
        current_level = next_level
    
    lines.append(f"\n{'=' * 60}")
    lines.append(f"Merkle Root: {current_level[0]}")
    lines.append("=" * 60)
    
    return "\n".join(lines)


# ==================== 模块测试代码 ====================
if __name__ == "__main__":
    print("Merkle Tree 模块测试")
    print("=" * 60)
    
    # 测试用例 1：正常交易列表
    print("\n【测试1】4笔交易的 Merkle Tree")
    transactions = [
        "张三借用示波器#001",
        "李四归还万用表#002",
        "王五添加实验记录: 电路测试",
        "赵六申请使用实验室A"
    ]
    
    root = compute_merkle_root(transactions)
    print(f"交易数量: {len(transactions)}")
    print(f"Merkle Root: {root}")
    
    # 测试用例 2：修改一笔交易，观察 Root 变化
    print("\n【测试2】篡改检测演示")
    original_root = root
    
    # 篡改第一笔交易
    tampered_transactions = transactions.copy()
    tampered_transactions[0] = "张三借用示波器#999"  # 修改设备编号
    
    tampered_root = compute_merkle_root(tampered_transactions)
    print(f"原始 Root: {original_root[:32]}...")
    print(f"篡改 Root: {tampered_root[:32]}...")
    print(f"Root 相同: {original_root == tampered_root}")
    print("结论: 任何交易的修改都会导致 Merkle Root 完全改变！")
    
    # 测试用例 3：边界情况
    print("\n【测试3】边界情况")
    print(f"空列表 Root: {compute_merkle_root([])[:32]}...")
    print(f"单交易 Root: {compute_merkle_root(['唯一交易'])[:32]}...")
    
    # 测试用例 4：可视化
    print("\n【测试4】树结构可视化")
    print(visualize_merkle_tree(["Tx1", "Tx2", "Tx3"]))
