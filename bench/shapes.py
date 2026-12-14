"""训练基准的 10 种网络形状（按论文描述重新实现，去重标准：区级放行图 + 攻击入口区 + 目标区相同即视为同一形状）。

每种形状给出：
  zones      区名 -> 放进该区的主机类别（public 对外服务器、server 内部服务器、user 员工工作站、admin 管理员电脑）
  allow      区间放行规则 (源区, 目的区, 允许的服务类别集合或 'all')；同一区内部默认全通
  outbound   能访问外网网页的区（客户端攻击需要访问攻击者控制的网页）
  target     数据库（攻击目标）所在的区
  source     出处（论文或基准）
类别名与服务目录的 category 一致：web、mail、file、nfs、login、vpn、proxy、db、dns、monitor、remote_desktop、other、ai_app。
外网只能访问 public 类主机上的对外服务（EXPOSED）。
"""
from __future__ import annotations

EXPOSED = {'web', 'mail', 'vpn'}
ALL = 'all'

SHAPES = {
    'flat': {
        'zones': {'lan': ['public', 'server', 'user', 'admin']},
        'allow': [],
        'outbound': ['lan'], 'target': 'lan',
        'source': 'flat network baseline (no internal segmentation)'},
    'two_zone': {
        'zones': {'dmz': ['public'], 'internal': ['server', 'user', 'admin']},
        'allow': [('internal', 'dmz', ALL), ('dmz', 'internal', {'db'})],
        'outbound': ['internal'], 'target': 'internal',
        'source': 'two-zone DMZ -> data (web tier talks to database tier)'},
    'dmz_star': {
        'zones': {'dmz': ['public'], 'lan': ['server', 'user', 'admin']},
        'allow': [('lan', 'dmz', ALL)],
        'outbound': ['lan', 'dmz'], 'target': 'lan',
        'source': 'AIT-LDS v2 (Landauer et al., TDSC 2023), CAM-LDS P1, Equifax-style'},
    'star_user': {
        'zones': {'dmz': ['public'], 'srv': ['server'], 'user': ['user'], 'admin': ['admin']},
        'allow': [('admin', 'dmz', ALL), ('admin', 'srv', ALL), ('admin', 'user', ALL), ('srv', 'dmz', ALL),
                  ('user', 'dmz', {'web', 'mail'}), ('user', 'srv', {'web', 'file', 'nfs', 'mail'})],
        'outbound': ['user', 'admin', 'srv'], 'target': 'srv',
        'source': 'CAM-LDS / AttackBed original (Landauer et al. 2026), MHBench Enterprise A/B, Palma LAN'},
    'dmz_hub': {
        'zones': {'dmz': ['public'], 'sub1': ['server', 'user'], 'sub2': ['server', 'user', 'admin']},
        'allow': [('dmz', 'sub1', ALL), ('dmz', 'sub2', ALL), ('sub1', 'dmz', ALL), ('sub2', 'dmz', ALL)],
        'outbound': ['sub1', 'sub2'], 'target': 'sub2',
        'source': 'NASimEmu md2 (Janisch et al., arXiv 2305.17246): DMZ is the only hub between subnets'},
    'chain': {
        'zones': {'dmz': ['public'], 'user': ['user'], 'ops': ['server', 'admin']},
        'allow': [('dmz', 'user', {'login', 'web', 'file'}), ('user', 'dmz', ALL), ('user', 'ops', ALL), ('ops', 'user', ALL),
                  ('ops', 'dmz', ALL)],
        'outbound': ['user'], 'target': 'ops',
        'source': 'AIT-LDS P2 depth variant, CAGE Challenge 2 (user -> enterprise -> operational)'},
    'admin_jump': {
        'zones': {'dmz': ['public'], 'user': ['user'], 'admin': ['admin'], 'srv': ['server']},
        'allow': [('user', 'dmz', ALL), ('user', 'srv', {'web', 'file', 'nfs', 'mail'}),
                  ('user', 'admin', {'login', 'remote_desktop'}), ('admin', 'srv', ALL), ('admin', 'dmz', ALL),
                  ('srv', 'dmz', ALL)],
        'outbound': ['user'], 'target': 'srv',
        'source': 'CAM-LDS P5 admin jump zone, MHBench Enterprise C'},
    'two_site': {
        'zones': {'dmz_a': ['public'], 'lan_a': ['server', 'user'], 'lan_b': ['server', 'user', 'admin']},
        'allow': [('lan_a', 'dmz_a', ALL), ('lan_b', 'dmz_a', ALL), ('lan_a', 'lan_b', ALL), ('lan_b', 'lan_a', ALL)],
        'outbound': ['lan_a', 'lan_b'], 'target': 'lan_b',
        'source': 'AIT-LDS P4 two-site variant (sites joined by a VPN tunnel)'},
    'cage4': {
        'zones': {'public': ['public'], 'hq_admin': ['admin'], 'hq_office': ['user'], 'contractor': ['user'],
                  'op_a_restricted': ['server'], 'op_a_operational': ['server'],
                  'op_b_restricted': ['server'], 'op_b_operational': ['server']},
        'allow': [('hq_admin', z, ALL) for z in ('public', 'hq_office', 'op_a_restricted', 'op_a_operational',
                                                    'op_b_restricted', 'op_b_operational', 'contractor')]
                 + [('hq_office', 'public', ALL), ('hq_office', 'op_a_restricted', {'web', 'file'}),
                    ('hq_office', 'op_b_restricted', {'web', 'file'}), ('contractor', 'op_a_restricted', {'web'}),
                    ('op_a_restricted', 'op_a_operational', ALL), ('op_a_operational', 'op_a_restricted', ALL),
                    ('op_b_restricted', 'op_b_operational', ALL), ('op_b_operational', 'op_b_restricted', ALL)],
        'outbound': ['hq_office', 'contractor'], 'target': 'op_b_operational',
        'source': 'CAGE Challenge 4 (multi-site: HQ, two deployed networks, contractor network; one static mission phase)'},
    'nasim_tree': {
        'zones': {'dmz': ['public'], 't1': ['server', 'user'], 't2': ['server', 'user'], 't11': ['server'],
                  't12': ['server', 'user'], 't21': ['server'], 't22': ['server', 'admin']},
        'allow': [('dmz', 't1', {'login', 'web', 'file'}), ('dmz', 't2', {'login', 'web', 'file'}),
                  ('t1', 't11', {'login', 'web', 'file'}), ('t1', 't12', {'login', 'web', 'file'}),
                  ('t2', 't21', {'login', 'web', 'file'}), ('t2', 't22', {'login', 'web', 'file'}),
                  ('t1', 'dmz', ALL), ('t2', 'dmz', ALL), ('t11', 't1', ALL), ('t12', 't1', ALL),
                  ('t21', 't2', ALL), ('t22', 't2', ALL)],
        'outbound': ['t1', 't2', 't12'], 'target': 't22',
        'source': 'NASim generated scenarios (Schwartz & Kurniawati 2019): growing tree of subnets'},
}

# 主机类别 -> 角色（角色画像取自 AIT-LDS 和 CAM-LDS 的参照主机）
ROLE_CLASSES = {
    'public': ['webserver', 'mail', 'vpn', 'cloud_share', 'videoserver', 'reposerver', 'docker'],
    'server': ['internal_share', 'intranet_server', 'monitoring', 'wazuh', 'linuxshare'],
    'user': ['internal_employee', 'client'],
    'admin': ['adminpc'],
}
ROLE_TEMPLATE = {'webserver': 'ait', 'mail': 'ait', 'vpn': 'ait', 'cloud_share': 'ait', 'internal_share': 'ait',
                 'intranet_server': 'ait', 'monitoring': 'ait', 'internal_employee': 'ait', 'videoserver': 'attackbed',
                 'reposerver': 'attackbed', 'docker': 'attackbed', 'wazuh': 'attackbed', 'linuxshare': 'attackbed',
                 'client': 'attackbed', 'adminpc': 'attackbed'}
AI_HOST_ROLES = {'intranet_server', 'docker'}      # 可装 AI 新软件的内部应用服务器
