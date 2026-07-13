#!/bin/bash
# 文件包含漏洞 自动化验证测试脚本
BASE="http://127.0.0.1:5000"
PASS=0; FAIL=0; TOTAL=0

echo "=========================================="
echo "  文件包含漏洞 修复验证测试"
echo "  目标: $BASE"
echo "  日期: $(date)"
echo "=========================================="
echo ""

test_case() {
    TOTAL=$((TOTAL+1))
    local name="$1" expect="$2" label="$3"
    local resp=$(curl -s -o /tmp/lfi_resp.txt -w "%{http_code}" "$BASE/page?name=$name" 2>/dev/null)
    local body=$(cat /tmp/lfi_resp.txt)

    if echo "$resp" | grep -q "$expect"; then
        echo "  ✅ PASS: $label ($resp)"
        PASS=$((PASS+1))
    else
        echo "  ❌ FAIL: $label (期望 $expect, 实际 $resp)"
        FAIL=$((FAIL+1))
    fi
}

echo "----- 攻击类测试（所有应返回 400）-----"
echo ""
test_case "help" "200" "正常加载 help 页面"
echo "（仅此用例应正常返回 200）"
echo ""

test_case "../app.py" "400" "路径遍历 ../app.py"
test_case "../../../etc/passwd" "400" "路径遍历 /etc/passwd"
test_case ".htaccess" "400" "隐藏文件 .htaccess"
test_case "%2e%2e%2fapp.py" "400" "URL编码绕过 ../app.py"
test_case "%252e%252e%252fapp.py" "400" "双重URL编码绕过"
test_case "..%2fconfig.py" "400" "混合编码绕过"
test_case "../config" "400" "无后缀遍历"
test_case ".env" "400" "环境变量文件"
test_case "nonexist" "200" "不存在的页面(正常返回提示)"

echo ""
echo "=========================================="
echo "  测试结果: $PASS/$TOTAL 通过"
echo "=========================================="
rm -f /tmp/lfi_resp.txt
