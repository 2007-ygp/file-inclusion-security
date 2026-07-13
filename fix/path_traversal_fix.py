# ============================================================
# 路径遍历防护核心类 — 三层防御
# ============================================================
import os

PAGES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pages")


def layer1_block_traversal(name):
    """Layer 1: 黑名单过滤路径遍历字符"""
    # 检测 ../ 路径遍历
    if "../" in name or "..\\" in name:
        return "非法请求：禁止使用路径遍历字符"
    # 检测 / 路径分隔符
    if "/" in name or "\\" in name:
        return "非法请求：禁止使用路径分隔符"
    # 检测 . 开头隐藏文件
    if name.startswith("."):
        return "非法请求：禁止访问隐藏文件"
    return None


def layer2_normalize_and_bind(name):
    """Layer 2: 路径规范化 + 范围绑定到 pages/"""
    safe_path = os.path.normpath(os.path.join(PAGES_DIR, name))

    # 核心验证：最终路径必须在 pages/ 目录内
    if not safe_path.startswith(os.path.normpath(PAGES_DIR)):
        return None, "非法请求：文件路径越界"

    return safe_path, None


def layer3_read_file(safe_path):
    """Layer 3: 安全检查后读取文件"""
    content = ""
    if os.path.exists(safe_path) and os.path.isfile(safe_path):
        with open(safe_path, "r", encoding="utf-8") as f:
            content = f.read()
    else:
        # 尝试补充 .html 后缀
        safe_path_html = safe_path + ".html"
        if os.path.exists(safe_path_html) and os.path.isfile(safe_path_html):
            with open(safe_path_html, "r", encoding="utf-8") as f:
                content = f.read()
        else:
            content = "页面不存在"
    return content


def safe_load_page(name):
    """安全加载页面的完整流程"""
    # Layer 1
    error = layer1_block_traversal(name)
    if error:
        return None, error

    # Layer 2
    safe_path, error = layer2_normalize_and_bind(name)
    if error:
        return None, error

    # Layer 3
    content = layer3_read_file(safe_path)
    return content, None
