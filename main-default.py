import os
import time
import requests
import re
import logging
from typing import Dict, List, Optional
from alibabacloud_swas_open20200601.client import Client as SwasClient
from alibabacloud_tea_openapi import models as open_api_models
from alibabacloud_swas_open20200601 import models as swas_models

# ================= 配置区域 =================
ACCESS_KEY_ID = os.getenv('ALI_KEY_ID')
ACCESS_KEY_SECRET = os.getenv('ALI_KEY_SECRET')
BARK_URL = os.getenv('BARK_URL')
DEFAULT_TARGET_PORT = os.getenv('DEFAULT_TARGET_PORT', '22')
CHECK_INTERVAL = int(os.getenv('CHECK_INTERVAL', '1800'))

# 统一多实例配置（推荐）:
# FIREWALL_TARGETS=region:instance_id[:port[:name]]|region:instance_id|...
# 示例:
# cn-shenzhen:04e17...:42322:深圳|us-west-1:613b...:42322:美国1|us-west-1:abc...:42322:美国2
FIREWALL_TARGETS = os.getenv('FIREWALL_TARGETS', '').strip()

# 兼容旧配置（未设置 FIREWALL_TARGETS 时生效）
REGION_ID = os.getenv('ALI_REGION', 'cn-shenzhen')
INSTANCE_ID = os.getenv('INSTANCE_ID')
US_REGION_ID = os.getenv('US_ALI_REGION', 'us-west-1')
US_INSTANCE_ID = os.getenv('US_INSTANCE_ID')
US_TARGET_PORT = os.getenv('US_TARGET_PORT', DEFAULT_TARGET_PORT)
# ===========================================

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')


def send_bark_notification(title, content, is_error=False):
    """发送 Bark 通知"""
    if not BARK_URL:
        return
    try:
        url = BARK_URL
        if not url.startswith('http'):
            url = f"https://api.day.app/{url}"

        payload = {
            'title': title,
            'body': content,
            'group': 'AliyunFirewall',
            'icon': 'https://img.alicdn.com/tfs/TB1..5.p.T1gK0jSZFhXXaAtVXa-400-400.png'
        }
        requests.post(url, data=payload, timeout=5)
        logging.info(f"Bark 通知已发送: {title}")
    except Exception as e:
        logging.error(f"Bark 通知发送失败: {e}")


def get_current_ip():
    """获取公网IP (多节点高可用机制，防止 cip.cc 宕机阻塞)"""
    ip_apis = [
        'http://members.3322.org/dyndns/getip',
        'https://myip.ipip.net',
        'http://icanhazip.com',
        'http://api.ipify.org',
        'http://cip.cc',
        'http://ifconfig.me/ip'
    ]

    headers = {'User-Agent': 'curl/7.68.0'}

    for url in ip_apis:
        try:
            resp = requests.get(url, headers=headers, timeout=5)
            resp.encoding = 'utf-8'
            resp.raise_for_status()
            text = resp.text

            match = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text)
            if match:
                ip = match.group(0)
                if not ip.startswith(('10.', '192.168.', '172.', '127.')):
                    return ip

        except Exception as e:
            logging.warning(f"接口 {url} 获取 IP 失败，正在尝试下一个...")
            continue

    logging.error("严重错误：所有 IP 接口均请求失败，请检查本机网络连接！")
    return None


def create_client(region_id):
    config = open_api_models.Config(
        access_key_id=ACCESS_KEY_ID,
        access_key_secret=ACCESS_KEY_SECRET
    )
    config.endpoint = f'swas.{region_id}.aliyuncs.com'
    return SwasClient(config)


def fetch_all_rules(client, region_id, instance_id):
    """全量翻页拉取防火墙规则"""
    rules = []
    page_number = 1
    page_size = 100

    while True:
        list_request = swas_models.ListFirewallRulesRequest(
            instance_id=instance_id,
            region_id=region_id,
            page_number=page_number,
            page_size=page_size
        )
        rules_response = client.list_firewall_rules(list_request)
        page_rules = rules_response.body.firewall_rules

        if not page_rules:
            break

        rules.extend(page_rules)

        if len(page_rules) < page_size:
            break

        page_number += 1

    return rules


def update_target(client, current_ip, target):
    """更新单个实例的对应端口规则，并返回汇总结果"""
    region_id = target['region_id']
    instance_id = target['instance_id']
    target_port = target['target_port']
    target_name = target['name']
    result = {
        'name': target_name,
        'region_id': region_id,
        'instance_id': instance_id,
        'updated': 0,
        'failed_ports': [],
        'message': ''
    }

    rules = fetch_all_rules(client, region_id, instance_id)
    target_rule = next((r for r in rules if str(r.port) == str(target_port)), None)

    if not target_rule:
        result['message'] = f"未找到基准端口 {target_port} 的规则"
        return result

    old_ip = target_rule.source_cidr_ip
    if old_ip == current_ip:
        result['message'] = f"IP一致 ({current_ip})，扫描 {len(rules)} 条规则，无需更新"
        return result

    logging.info(f"[{target_name}] IP 变更 [{old_ip} -> {current_ip}]，全量规则总数: {len(rules)}")
    rules_to_update = [r for r in rules if r.source_cidr_ip == old_ip]

    for rule in rules_to_update:
        try:
            modify_req = swas_models.ModifyFirewallRuleRequest(
                instance_id=instance_id,
                region_id=region_id,
                rule_id=rule.rule_id,
                rule_protocol=rule.rule_protocol,
                port=rule.port,
                source_cidr_ip=current_ip,
                remark=rule.remark
            )
            client.modify_firewall_rule(modify_req)
            result['updated'] += 1
            logging.info(f"[{target_name}] 规则 {rule.port} 修改成功")
            time.sleep(0.5)
        except Exception as e:
            logging.error(f"[{target_name}] 规则 {rule.port} 修改失败: {e}")
            result['failed_ports'].append(str(rule.port))

    if result['failed_ports']:
        result['message'] = f"尝试更新 {len(rules_to_update)} 条，成功 {result['updated']}，失败 {len(result['failed_ports'])}"
    elif result['updated'] > 0:
        result['message'] = f"成功更新 {result['updated']} 条规则到 {current_ip}"
    else:
        result['message'] = "逻辑异常：未执行任何更新"

    return result


def _parse_target_entry(entry: str, default_port: str) -> Optional[dict]:
    """解析单条目标: region:instance_id[:port[:name]]"""
    entry = entry.strip()
    if not entry or entry.startswith('#'):
        return None

    parts = [p.strip() for p in entry.split(':') if p.strip()]
    if len(parts) < 2:
        raise ValueError(f"目标格式错误: {entry}，应为 region:instance_id[:port[:name]]")

    region_id, instance_id = parts[0], parts[1]
    target_port = parts[2] if len(parts) >= 3 else default_port
    name = parts[3] if len(parts) >= 4 else f"{region_id}/{instance_id[:8]}"

    return {
        'name': name,
        'region_id': region_id,
        'instance_id': instance_id,
        'target_port': target_port,
    }


def parse_firewall_targets(raw: str, default_port: str) -> List[dict]:
    """从 FIREWALL_TARGETS 解析多实例列表"""
    targets = []
    seen = set()

    for chunk in re.split(r'[|\n;]+', raw):
        target = _parse_target_entry(chunk, default_port)
        if not target:
            continue

        key = (target['region_id'], target['instance_id'])
        if key in seen:
            logging.warning("跳过重复实例配置: %s", target['name'])
            continue
        seen.add(key)
        targets.append(target)

    return targets


def build_targets_from_legacy() -> List[dict]:
    """兼容旧环境变量配置"""
    targets = []

    if INSTANCE_ID:
        targets.append({
            'name': '中国实例',
            'region_id': REGION_ID,
            'instance_id': INSTANCE_ID,
            'target_port': DEFAULT_TARGET_PORT,
        })

    if US_INSTANCE_ID:
        targets.append({
            'name': '美国(硅谷)实例',
            'region_id': US_REGION_ID,
            'instance_id': US_INSTANCE_ID,
            'target_port': US_TARGET_PORT,
        })

    return targets


def load_targets() -> List[dict]:
    if FIREWALL_TARGETS:
        targets = parse_firewall_targets(FIREWALL_TARGETS, DEFAULT_TARGET_PORT)
        if not targets:
            raise ValueError("FIREWALL_TARGETS 已设置但未解析到任何有效实例")
        return targets
    return build_targets_from_legacy()


def build_bark_content(current_ip, results):
    lines = [f"当前公网IP: {current_ip}"]
    for item in results:
        line = f"{item['name']} ({item['region_id']}): {item['message']}"
        if item['failed_ports']:
            line = f"{line}，失败端口: {','.join(item['failed_ports'])}"
        lines.append(line)
    return "\n".join(lines)


def main():
    if not all([ACCESS_KEY_ID, ACCESS_KEY_SECRET]):
        logging.error("启动失败: 缺少 ALI_KEY_ID / ALI_KEY_SECRET")
        send_bark_notification("脚本启动失败", "缺少必要的环境变量配置", is_error=True)
        return

    try:
        targets = load_targets()
    except ValueError as e:
        logging.error("启动失败: %s", e)
        send_bark_notification("脚本启动失败", str(e), is_error=True)
        return

    if not targets:
        logging.error("启动失败: 未配置任何实例目标")
        send_bark_notification("脚本启动失败", "请配置 FIREWALL_TARGETS 或 INSTANCE_ID", is_error=True)
        return

    clients: Dict[str, SwasClient] = {}
    for target in targets:
        region_id = target['region_id']
        if region_id not in clients:
            clients[region_id] = create_client(region_id)

    logging.info(
        "服务已启动，共 %d 个实例: %s",
        len(targets),
        ", ".join([f"{t['name']}@{t['region_id']}" for t in targets]),
    )

    while True:
        try:
            current_ip = get_current_ip()
            if not current_ip:
                logging.warning("本次循环 IP 获取失败，等待重试...")
                time.sleep(60)
                continue

            logging.info(f"当前公网IP: {current_ip}")
            results: List[dict] = []
            has_any_failure = False
            has_any_update = False

            for target in targets:
                target_client = clients[target['region_id']]
                target_result = update_target(target_client, current_ip, target)
                results.append(target_result)
                logging.info("[%s] %s", target['name'], target_result['message'])

                if target_result['failed_ports']:
                    has_any_failure = True
                if target_result['updated'] > 0:
                    has_any_update = True

            if has_any_failure:
                send_bark_notification("多实例更新失败", build_bark_content(current_ip, results), is_error=True)
            elif has_any_update:
                send_bark_notification("多实例来源IP更新成功", build_bark_content(current_ip, results))
            else:
                logging.info("所有目标实例均无需更新。")

        except Exception as e:
            import traceback
            logging.error(f"运行发生严重错误: {e}\n{traceback.format_exc()}")
            send_bark_notification("更新失败 (程序错误)", f"详细错误: {str(e)}", is_error=True)

        time.sleep(CHECK_INTERVAL)


if __name__ == '__main__':
    main()
