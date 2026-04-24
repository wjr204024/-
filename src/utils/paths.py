"""
路径配置模块
============

本模块解决 Python 项目中常见的模块导入问题。

【问题背景】
当使用 Streamlit 运行 app.py 时（如 streamlit run app.py），
Python 的工作目录可能不在项目根目录，导致无法正确导入 src 下的模块。
常见错误：ModuleNotFoundError: No module named 'src'

【解决方案】
通过 setup_project_root() 函数，在运行时动态将项目根目录添加到 sys.path，
确保 Python 解释器能够正确找到所有自定义模块。

【使用方法】
在 app.py 的最开头加入：
    from src.utils.paths import setup_project_root
    setup_project_root()

或者更简单地，如果直接导入失败，可以在 app.py 开头这样写：
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent))
    
    from src.utils.paths import setup_project_root
    setup_project_root()
"""

import sys
from pathlib import Path


def setup_project_root() -> Path:
    """
    将项目根目录添加到 Python 的模块搜索路径中
    
    【工作原理】
    1. 获取当前文件 (paths.py) 的绝对路径
    2. 向上回溯两级目录（src/utils -> src -> 项目根目录）
    3. 将项目根目录路径添加到 sys.path 的开头
    4. 这样 Python 就能正确识别 from src.xxx import yyy 的导入语句
    
    Returns:
        Path: 项目根目录的 Path 对象
        
    Example:
        >>> from src.utils.paths import setup_project_root
        >>> project_root = setup_project_root()
        >>> print(f"项目根目录: {project_root}")
    """
    # 获取当前文件的绝对路径
    current_file = Path(__file__).resolve()
    
    # 计算项目根目录：从 src/utils/paths.py 向上两级
    # paths.py -> utils -> src -> 项目根目录
    project_root = current_file.parent.parent.parent
    
    # 将根目录转换为字符串
    root_str = str(project_root)
    
    # 如果根目录不在 sys.path 中，添加到开头
    # 添加到开头（index=0）可以确保优先搜索项目目录
    if root_str not in sys.path:
        sys.path.insert(0, root_str)
        print(f"[paths.py] 已添加项目根目录到 sys.path: {root_str}")
    
    return project_root


def get_project_root() -> Path:
    """
    获取项目根目录路径（不修改 sys.path）
    
    Returns:
        Path: 项目根目录的 Path 对象
    """
    current_file = Path(__file__).resolve()
    return current_file.parent.parent.parent


def get_data_dir() -> Path:
    """
    获取数据目录路径
    
    数据目录用于存放：
    - blockchain.json: 区块链持久化数据
    - 用户上传的文件
    
    Returns:
        Path: 数据目录的 Path 对象
    """
    return get_project_root() / "data"


def get_blockchain_file() -> Path:
    """
    获取区块链数据文件的路径
    
    Returns:
        Path: blockchain.json 文件的 Path 对象
    """
    return get_data_dir() / "blockchain.json"


# ==================== 模块测试代码 ====================
if __name__ == "__main__":
    print("路径配置模块测试")
    print("=" * 50)
    
    # 测试各个路径函数
    project_root = setup_project_root()
    print(f"项目根目录: {project_root}")
    print(f"数据目录: {get_data_dir()}")
    print(f"区块链文件: {get_blockchain_file()}")
    
    # 验证路径是否存在
    print(f"\n路径存在性检查:")
    print(f"  项目根目录存在: {project_root.exists()}")
    print(f"  数据目录存在: {get_data_dir().exists()}")
    
    # 打印 sys.path 验证
    print(f"\nsys.path 前3项:")
    for i, p in enumerate(sys.path[:3]):
        print(f"  [{i}] {p}")
