"""只在VS Code启动时运行的匹配回归测试；不运行完整AIT实验。

覆盖补丁版本/epoch/tilde、未知条件、AND/OR，以及不能把DoS或泄露标成RCE。
"""
from __future__ import annotations

import shutil
import subprocess
import unittest
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

from .vulnerabilities import effects, choose_effects
from .oval import HostEvaluator, OvalDocument, combine, debian_compare

OVAL_DIRECTORY: Path | None = None


class VersionTests(unittest.TestCase):
    """输入完整Debian版本；输出与dpkg权威比较结果相同的断言。"""
    def test_against_dpkg(self):
        """目标：用系统dpkg交叉检查边界；输入代表性版本；输出断言，缺dpkg时跳过。"""
        if not shutil.which('dpkg'): self.skipTest('dpkg未安装，不能交叉核对Debian版本')
        pairs = [('1:7.6p1-4ubuntu0.5','1:7.6p1-4ubuntu0.6'),
                 ('0.105-20ubuntu0.18.04.5','0.105-20ubuntu0.18.04.6'),
                 ('2.4.29-1ubuntu4.21','2.4.29-1ubuntu4.21'), ('2:1.0-1','1:99.0-9'),
                 ('1.0~rc1-1','1.0-1'), ('1.0-1+esm1','1.0-1'),
                 ('1.0-001','1.0-1'), ('1.0a','1.0+'), ('1.0','1.0-0'), ('1.0-1~','1.0-1')]
        for left,right in pairs:
            with self.subTest(left=left,right=right):
                actual = debian_compare(left,right)
                operation = 'lt' if actual < 0 else ('gt' if actual > 0 else 'eq')
                self.assertEqual(subprocess.run(['dpkg','--compare-versions',left,operation,right], check=False).returncode,0)

    def test_three_valued_logic(self):
        """目标：缺证据不等于成立；输入True/False/None组合；输出断言。"""
        self.assertIsNone(combine([True,None],'AND'))
        self.assertIs(combine([False,None],'AND'),False)
        self.assertIs(combine([True,None],'OR'),True)
        self.assertIsNone(combine([False,None],'OR'))


class MappingTests(unittest.TestCase):
    """输入漏洞描述；输出不同漏洞类型不会被无条件混用的断言。"""
    def test_remote_execution(self):
        """目标：确认明确远程代码执行可映射；输入描述str；输出断言。"""
        self.assertIn(('remoteExploit','privEscalation'),effects('An unauthenticated remote attacker can execute arbitrary code.'))

    def test_dos_is_not_execution(self):
        """目标：DoS不产生execCode类型；输入描述str；输出断言。"""
        self.assertEqual(effects('A remote attacker can cause a denial of service.'),[('remoteExploit','denialOfService')])

    def test_information_disclosure_is_not_execution(self):
        """目标：CIA高分或网络向量不等于RCE；输入泄露描述/CVSS；输出空映射断言。"""
        self.assertEqual(effects('Remote attackers can read restricted files.','CVSS:3.1/AV:N/C:H/I:H/A:H'),[])

    def test_local_prerequisite(self):
        """目标：本地提权保留本地前提；输入描述str；输出localExploit断言。"""
        self.assertEqual(effects('A local user can escalate their privileges.'),[('localExploit','privEscalation')])

    def test_nondefault_configuration_is_pending(self):
        """目标：不从版本推断特殊配置；输入非默认配置描述；输出待审核断言。"""
        result = choose_effects({'host':'h'},'openssh','CVE-2021-41617',
                              [('localExploit','privEscalation')],{},
                              'Privilege escalation with non-default AuthorizedKeysCommand configuration.',False)
        self.assertEqual(result[0],[])
        self.assertEqual(result[1],'pending_configuration_review')


class ActualOvalTests(unittest.TestCase):
    """直接使用用户XML验证两个真实Ubuntu补丁边界；这些是测试夹具，不是额外伪造实验Facts。"""
    @classmethod
    def setUpClass(cls):
        """目标：加载一次真实CVE XML；输入模块级目录Path；输出类级只读索引。"""
        if OVAL_DIRECTORY is None: raise unittest.SkipTest('未设置OVAL_DIRECTORY')
        cls.document = OvalDocument(OVAL_DIRECTORY / 'com.ubuntu.bionic.cve.oval.xml')

    def evaluate_cve(self,cve: str,package: str,version: str) -> list:
        """目标：用最小资产夹具检查真实定义；输入CVE/包/版本str；输出bool|None列表。"""
        asset = {'distribution':'Ubuntu','release':'bionic','kernel':'',
                 'packages':{package:[{'version':version,'arch':'amd64'}]}}
        evaluator = HostEvaluator(self.document,asset)
        results = [evaluator.definition(i).value for i,d in self.document.definitions.items()
                   if cve in self.document.metadata(d)['cves']]
        self.assertTrue(results,msg=f'输入OVAL中没有{cve}')
        return results

    def test_apache_backport_fixed(self):
        """目标：Ubuntu回移补丁不能误报；输入已修复Apache版本；输出无True匹配断言。"""
        self.assertNotIn(True,self.evaluate_cve('CVE-2021-44790','apache2','2.4.29-1ubuntu4.21'))

    def test_pwnkit_version_boundary(self):
        """目标：相邻版本在修复边界两侧；输入policykit-1 .5/.6；输出受影响/已修复断言。"""
        self.assertIn(True,self.evaluate_cve('CVE-2021-4034','policykit-1','0.105-20ubuntu0.18.04.5'))
        self.assertNotIn(True,self.evaluate_cve('CVE-2021-4034','policykit-1','0.105-20ubuntu0.18.04.6'))


def run_tests(oval_directory: Path) -> dict:
    """目标：在用户终端运行测试集合；输入XML目录Path；输出测试数量/成功/跳过统计dict。"""
    global OVAL_DIRECTORY
    OVAL_DIRECTORY = oval_directory
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return {'passed':result.wasSuccessful(), 'tests':result.testsRun, 'failures':len(result.failures),
            'errors':len(result.errors), 'skipped':len(result.skipped)}
