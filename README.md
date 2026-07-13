# 文件包含漏洞安全专项报告

> **目标**: http://192.168.40.129:5000  
> **漏洞类型**: LFI（Local File Inclusion）路径遍历 + 任意文件读取  
> **OWASP 分类**: A01:2021 Broken Access Control  
> **日期**: 2026-07-13  

---

## 项目结构

```
file-inclusion-security/
├── README.md                     # 项目说明
├── REPORT.md                     # 完整报告文档
├── payloads/
│   ├── poc1_path_traversal.sh    # POC 1: 路径遍历读取系统文件
│   ├── poc2_source_code.sh       # POC 2: 读取应用源码
│   └── poc3_url_encode.sh        # POC 3: URL编码绕过尝试
├── fix/
│   ├── app.py                    # 修复后的完整源码
│   └── path_traversal_fix.py     # 路径遍历防护核心类
└── test/
    └── test_lfi.sh               # 自动化验证测试脚本
```

## 漏洞速览

| 漏洞 | 风险等级 | 攻击方式 | 修复状态 |
|------|:--------:|---------|:--------:|
| 路径遍历读取系统文件 | 🔴 严重 | `/page?name=../../../etc/passwd` | ✅ 已修复 |
| 任意文件读取应用源码 | 🔴 严重 | `/page?name=../app.py` | ✅ 已修复 |
| 隐藏文件读取 | 🟡 高 | `/page?name=.htaccess` | ✅ 已修复 |
| URL编码绕过 | 🟡 高 | `/page?name=%2e%2e%2f` | ✅ 已修复 |

## 快速验证

```bash
# 修复前：路径遍历成功读取系统文件（返回400表示已修复）
curl "http://192.168.40.129:5000/page?name=../app.py"
# → 修复前: 返回源码 | 修复后: 400 "非法请求"

# 修复后：正常功能可用
curl "http://192.168.40.129:5000/page?name=help"
# → 返回帮助中心内容
```
