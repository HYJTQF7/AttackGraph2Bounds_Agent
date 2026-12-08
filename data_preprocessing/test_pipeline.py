"""公共前处理回归检查；仅供用户手动启动，本次编写不执行。"""
import unittest
from pathlib import Path

from .network import NetworkModel
from .sampling import candidate_id, selected


class SamplingTests(unittest.TestCase):
    """验证候选分配身份、边界概率与顺序无关性；不依赖AIT数据或推理引擎。"""
    def test_endpoints_and_identity(self):
        """目标：0/1概率准确；输入固定候选；输出断言。"""
        ident=candidate_id('h','wpdiscuz','7.0.4','CVE-2020-24186')
        self.assertFalse(selected(ident,0,42))
        self.assertTrue(selected(ident,1,42))
        self.assertEqual(selected(ident,0.1,42),selected(ident,0.1,42))

    def test_order_and_effects_do_not_change_sampling(self):
        """目标：文件顺序和影响类型不改变抽样；输入同一候选多种影响；输出断言。"""
        ids=[candidate_id('h',f'program{i}','1.0',f'CVE-2020-{1000+i}') for i in range(40)]
        left={x for x in ids if selected(x,0.1,42)}
        right={x for x in reversed(ids) if selected(x,0.1,42)}
        self.assertEqual(left,right)
        # impact不在candidate_id参数中；同一漏洞的RCE/DoS不能被独立抽两次。
        self.assertEqual(candidate_id('h','apache','1','CVE-2020-1000'),candidate_id('h','apache2','1','CVE-2020-1000'))


class NetworkTests(unittest.TestCase):
    """用小型静态夹具检查默认拒绝、NAT及回环，不在用户网络上执行连接测试。"""
    def setUp(self):
        """目标：创建纯内存模型；输入无；输出测试实例。"""
        model=object.__new__(NetworkModel)
        model.firewall='fw'; model.ambiguous=set()
        model.ip_hosts={'192.0.2.2':'client','192.0.2.1':'fw','10.0.0.2':'backend','172.16.0.2':'inside'}
        model.servers={'client':{},'fw':{},'backend':{},'inside':{}}
        model.zones={'inet':'192.0.2.0/24','dmz':'10.0.0.0/24','lan':'172.16.0.0/24'}
        model.host_firewalls={'backend':'disabled','inside':'disabled'}
        model.tables={'rules':[{'tokens':['DNAT','inet','dmz:10.0.0.2','tcp','443','-'], 'source':'rules','line':1}],
                      'policy':[{'tokens':['all','all','REJECT'],'source':'policy','line':1}]}
        self.model=model

    def test_dnat_is_not_direct_backend_access(self):
        """目标：显式入口可达，直连私网仍拒绝；输入两个目标IP；输出断言。"""
        self.assertEqual(self.model.decision('192.0.2.2','192.0.2.1','tcp',443)['logical_dst'],'backend')
        self.assertEqual(self.model.decision('192.0.2.2','10.0.0.2','tcp',443)['status'],'deny')
        self.assertEqual(self.model.decision('192.0.2.2','192.0.2.1','tcp',22)['status'],'deny')

    def test_loopback_and_unknown_host_firewall(self):
        """目标：回环不远程开放，未知主机防火墙不放行；输入地址与状态；输出断言。"""
        self.assertEqual(self.model.decision('192.0.2.2','127.0.0.1','tcp',80)['status'],'deny')
        self.model.host_firewalls['backend']='unknown'
        self.assertEqual(self.model.decision('192.0.2.2','192.0.2.1','tcp',443)['status'],'unknown')

    def test_unmapped_public_address_is_unknown(self):
        """目标：不把任意公网IP当作已知Internet子网成员；输入外部IP；输出unknown断言。"""
        self.assertEqual(self.model.decision('192.0.2.2','54.171.230.55','tcp',443)['status'],'unknown')

    def test_unsupported_condition_is_not_allow(self):
        """目标：未支持的先行规则阻止无依据放行；输入未知选择器；输出断言。"""
        self.model.tables['rules'].insert(0,{'tokens':['ACCEPT','inet:+unknown','lan','tcp','80'],'source':'rules','line':0})
        self.assertEqual(self.model.decision('192.0.2.2','172.16.0.2','tcp',80)['status'],'unknown')


if __name__=='__main__':
    unittest.main(verbosity=2)
