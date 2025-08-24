# coding: utf-8
# Date 2022/3/29
# -------------------------------------------------------------------
# aapPanel
# -------------------------------------------------------------------
# Copyright (c) 2015-2099  aaPanel(www.aapanel.com) All rights reserved.
# -------------------------------------------------------------------
# 漏洞扫描
# -------------------------------------------------------------------
import json,re, time,os,sys
os.chdir("/www/server/panel")
sys.path.append("class/")
sys.path.append("class_v2/")
import public
import config
from projectModelV2.base import projectBase
from BTPanel import cache
from projectModelV2 import wordpress_scan
wordpress_site={}



class main(projectBase):
    __cachekey = public.Md5('vulnerability_scanning' + time.strftime('%Y-%m-%d'))
    __config_file = '/www/server/panel/config/vulnerability_scanning.json'
    __auth_msg = public.to_string(
        [27492, 21151, 33021, 20026, 20225, 19994, 29256, 19987, 20139, 21151, 33021, 65292, 35831, 20808, 36141, 20080,
         20225, 19994, 29256])
    __wordpress_scan=wordpress_scan.wordpress_scan()

    def __check_auth(self):
        try:
            from pluginAuth import Plugin
            plugin_obj = Plugin(False)
            plugin_list = plugin_obj.get_plugin_list()
            if int(plugin_list['ltd']) > time.time():
                return True
            return False
        except:
            return False

    def write_config(self, config=False):
        '''
        @name 写入配置文件
        @author lkq<2022-3-30>
        @param config 配置文件
        @return
        '''
        if config:
            public.WriteFile(self.__config_file, json.dumps(config))
        else:
            public.WriteFile(self.__config_file, json.dumps(self.getDefaultCms()))

    def get_config(self):
        '''
        @name 获取配置文件
        @author lkq<2022-3-23>
        @return
        '''
        if not os.path.exists(self.__config_file):
            self.write_config()
            return self.getDefaultCms()
        else:
            #  存在配置文件，则读取
            try:
                config = json.loads(public.ReadFile(self.__config_file))
            except:
                self.write_config()
                return self.getDefaultCms()
        if not cache.get(self.__cachekey):
            try:
                import requests
                config = requests.get("https://www.aapanel.com/DefaultCms.json").json()
                cache.set(self.__cachekey, '1', 3600)
                config = process_config(config)
                self.write_config(config)
            except:
                return self.getDefaultCms()
            return config
        else:
            return config


    def getDefaultCms(self):
        '''
        @name 获取默认CMS
        @time 2025-6-11
        '''
        result = [
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"XunRuiCMS",
        "ps":"The version of XunRuiCMS is too low",
        "name":"The version of XunRuiCMS is too low",
        "determine":["dayrui/My/Config/Version.php"],
        "version":{
            "type":"file",
            "file":"dayrui/My/Config/Version.php",
            "regular":"version.+'(\\d+.\\d+.\\d+)'",
            "regular_len":0,
            "vul_version":"3.2.0~4.5.4",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"dayrui/My/Config/Version.php",
                "regular":" if (preg_match('/(php|jsp|asp|exe|sh|cmd|vb|vbs|phtml)/i', $value)) {"
            }]
        },
        "repair":"Repair suggestion: https://www.xunruicms.com/bug/ \nUpgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"pbootcms",
        "ps":"pbootcms 3.0.0~3.0.4 has multiple high-risk vulnerabilities CNVD-2020-48981,CNVD-2020-48677,CNVD-2020-48469,CNVD-2020-57593,CNVD-2020-56006,CNVD-2021-00794,CNVD-2021-30081,CNVD-2021-30113,CNVD-2021-32163",
        "name":"pbootcms 2.0.0~2.0.8 has multiple high-risk vulnerabilities CNVD-2020-48981,CNVD-2020-48677,CNVD-2020-48469,CNVD-2020-57593,CNVD-2020-56006,CNVD-2021-00794,CNVD-2021-30081,CNVD-2021-30113,CNVD-2021-32163",
        "determine":["apps/common/version.php","core/basic/Config.php","apps/admin/view/default/js/mylayui.js","apps/api/controller/ContentController.php"],
        "version":{
            "type":"file",
            "file":"apps/common/version.php",
            "regular":"app_version.+'(\\d+.\\d+.\\d+)'",
            "regular_len":0,
            "vul_version":"3.0.0~3.0.4",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"apps/admin/controller/system/ConfigController.php",
                "regular":" if (preg_match('/(php|jsp|asp|exe|sh|cmd|vb|vbs|phtml)/i', $value)) {"
            }]
        },
        "repair":"Repair suggestion: https://www.pbootcms.com/changelog/ \nUpgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"pbootcms",
        "ps":"pbootcms 2.0.0~2.0.8 has multiple high-risk vulnerabilities CNVD-2020-04104,CNVD-2020-13536,CNVD-2020-24744,CNVD-2020-32198,CNVD-2020-32180,CNVD-2020-32177,CNVD-2020-31495,CNVD-2019-43060",
        "name":"pbootcms 2.0.0~2.0.8 has multiple high-risk vulnerabilities CNVD-2020-04104,CNVD-2020-13536,CNVD-2020-24744,CNVD-2020-32198,CNVD-2020-32180,CNVD-2020-32177,CNVD-2020-31495,CNVD-2019-43060",
        "determine":["apps/common/version.php","core/basic/Config.php","apps/admin/view/default/js/mylayui.js","apps/api/controller/ContentController.php"],
        "version":{
            "type":"file",
            "file":"apps/common/version.php",
            "regular":"app_version.+'(\\d+.\\d+.\\d+)'",
            "regular_len":0,
            "vul_version":"2.0.0~2.0.8",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"apps/home/controller/ParserController.php",
                "regular":" if (preg_match('/(\\$_GET\\[)|(\\$_POST\\[)|(\\$_REQUEST\\[)|(\\$_COOKIE\\[)|(\\$_SESSION\\[)|(file_put_contents)|(file_get_contents)|(fwrite)|(phpinfo)|(base64)|(`)|(shell_exec)|(eval)|(assert)|(system)|(exec)|(passthru)|(print_r)|(urldecode)|(chr)|(include)|(request)|(__FILE__)|(__DIR__)|(copy)/i', $matches[1][$i]))"
            }]
        },
        "repair":"Repair suggestion: https://www.pbootcms.com/changelog/ \nUpgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"pbootcms",
        "ps":"pbootcms 1.3.0~1.3.8 has multiple high-risk vulnerabilities CNVD-2018-26355,CNVD-2018-24253,CNVD-2018-26938,CNVD-2019-14855,CNVD-2019-27743,CNVD-2020-23841",
        "name":"pbootcms 1.3.0~1.3.8 has multiple high-risk vulnerabilities CNVD-2018-26355,CNVD-2018-24253,CNVD-2018-26938,CNVD-2019-14855,CNVD-2019-27743,CNVD-2020-23841",
        "determine":["apps/common/version.php","core/basic/Config.php","apps/admin/view/default/js/mylayui.js","apps/api/controller/ContentController.php"],
        "version":{
            "type":"file",
            "file":"apps/common/version.php",
            "regular":"app_version.+'(\\d+.\\d+.\\d+)'",
            "regular_len":0,
            "vul_version":"1.3.0~1.3.8",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"apps/admin/controller/system/ConfigController.php",
                "regular":"$config = preg_replace('/('' . $key . ''([\\s]+)?=>([\\s]+)?)[\\w'\"\\s,]+,/', '${1}'' . $value . '',', $config);"
            }]
        },
        "repair":"Repair suggestion: https://www.pbootcms.com/changelog/ \nUpgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"pbootcms",
        "ps":"pbootcms 1.2.0~1.2.2 has multiple high-risk vulnerabilities CNVD-2018-21503,CNVD-2018-19945,CNVD-2018-22854,CNVD-2018-22142,CNVD-2018-26780,CNVD-2018-24845",
        "name":"pbootcms 1.0.1~1.2.2 has multiple high-risk vulnerabilities CNVD-2018-21503,CNVD-2018-19945,CNVD-2018-22854,CNVD-2018-22142,CNVD-2018-26780,CNVD-2018-24845",
        "determine":["apps/common/version.php","core/basic/Config.php","apps/admin/view/default/js/mylayui.js","apps/api/controller/ContentController.php"],
        "version":{
            "type":"file",
            "file":"apps/common/version.php",
            "regular":"app_version.+'(\\d+.\\d+.\\d+)'",
            "regular_len":0,
            "vul_version":["1.2.0","1.2.1","1.2.2"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"apps/admin/controller/system/DatabaseController.php",
                "regular":"if ($value && ! preg_match('/(^|[\\s]+)(drop|truncate|set)[\\s]+/i', $value)) {"
            }]
        },
        "repair":"Repair suggestion: https://www.pbootcms.com/changelog/ \nUpgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"pbootcms",
        "ps":"pbootcms 1.1.9 has SQL injection vulnerability CNVD-2018-18069",
        "name":"pbootcms 1.1.9 has SQL injection vulnerability CNVD-2018-18069",
        "determine":["apps/common/version.php","core/basic/Config.php","apps/admin/view/default/js/mylayui.js","apps/api/controller/ContentController.php"],
        "version":{
            "type":"file",
            "file":"apps/common/version.php",
            "regular":"app_version.+'(\\d+.\\d+.\\d+)'",
            "regular_len":0,
            "vul_version":["1.1.9"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"core/function/handle.php",
                "regular":"if (Config::get('url_type') == 2 && strrpos($indexfile, 'index.php') !== false)"
            }]
        },
        "repair":"Repair suggestion: https://www.pbootcms.com/changelog/ \nUpgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"4",
        "cms_name":"pbootcms",
        "ps":"pbootcms 1.1.6~1.1.8 has front-end code execution vulnerability, multiple SQL injection vulnerabilities CNVD-2018-17412,CNVD-2018-17741,CNVD-2018-17747,CNVD-2018-17750,CNVD-2018-17751,CNVD-2018-17752,CNVD-2018-17753,CNVD-2018-17754",
        "name":"pbootcms 1.1.6~1.1.8 has front-end code execution vulnerability, multiple SQL injection vulnerabilities CNVD-2018-17412,CNVD-2018-17741,CNVD-2018-17747,CNVD-2018-17750,CNVD-2018-17751,CNVD-2018-17752,CNVD-2018-17753,CNVD-2018-17754",
        "determine":["apps/common/version.php","core/basic/Config.php","apps/admin/view/default/js/mylayui.js","apps/api/controller/ContentController.php"],
        "version":{
            "type":"file",
            "file":"apps/common/version.php",
            "regular":"app_version.+'(\\d+.\\d+.\\d+)'",
            "regular_len":0,
            "vul_version":["1.1.6","1.1.7","1.1.8"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"core/function/handle.php",
                "regular":"if (is_array($string)) { // Array processing\n        foreach ($string as $key => $value) {\n            $string[$key] = decode_slashes($value);\n        }"
            }]
        },
        "repair":"Repair suggestion: https://www.pbootcms.com/changelog/ \nUpgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"pbootcms",
        "ps":"pbootcms 1.1.4 has SQL injection vulnerabilities CNVD-2018-13335,CNVD-2018-13336",
        "name":"pbootcms 1.1.4 has SQL injection vulnerabilities CNVD-2018-13335,CNVD-2018-13336",
        "determine":["apps/common/version.php","core/basic/Config.php","apps/admin/view/default/js/mylayui.js","apps/api/controller/ContentController.php"],
        "version":{
            "type":"file",
            "file":"apps/common/version.php",
            "regular":"app_version.+'(\\d+.\\d+.\\d+)'",
            "regular_len":0,
            "vul_version":["1.1.4"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"core/extend/ueditor/php/controller.php",
                "regular":"if (! ini_get('session.auto_start') && ! isset($_SESSION)"
            }]
        },
        "repair":"Repair suggestion: https://www.pbootcms.com/changelog/ \nUpgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"maccms10",
        "ps":"maccms10 <=2022.1000.3025 has SSRF vulnerability, XSS vulnerability",
        "name":"maccms10 <=2022.1000.3025 has SSRF vulnerability, XSS vulnerability",
        "determine":["application/extra/version.php","application/api/controller/Wechat.php","thinkphp/library/think/Route.php","application/admin/controller/Upload.php"],
        "version":{
            "type":"file",
            "file":"application/extra/version.php",
            "regular":"code.+'(\\d+.\\d+.\\d+)'",
            "regular_len":0,
            "vul_version":["2022.1000.3025","2022.1000.3005","2022.1000.3024","2022.1000.3020","2022.1000.3023","2022.1000.3002","2022.1000.1099","2021.1000.1081"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"application/common/model/Actor.php",
                "regular":"$data[$filter_field] = mac_filter_xss($data[$filter_field]);"
            }]
        },
        "repair":"Repair suggestion: https://github.com/magicblack/maccms10/releases \nUpgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"maccms10",
        "ps":"maccms10 <=2022.1000.3024 has front-end arbitrary user login, back-end session verification bypass, back-end arbitrary file writing, arbitrary file deletion vulnerabilities",
        "name":"maccms10 <=2022.1000.3024 has front-end arbitrary user login, back-end session verification bypass, back-end arbitrary file writing, arbitrary file deletion vulnerabilities",
        "determine":["application/extra/version.php","application/api/controller/Wechat.php","thinkphp/library/think/Route.php","application/admin/controller/Upload.php"],
        "version":{
            "type":"file",
            "file":"application/extra/version.php",
            "regular":"code.+'(\\d+.\\d+.\\d+)'",
            "regular_len":0,
            "vul_version":["2022.1000.3005","2022.1000.3024","2022.1000.3020","2022.1000.3023","2022.1000.3002","2022.1000.1099","2021.1000.1081"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"application/common/model/Annex.php",
                "regular":"if (stripos($v['annex_file'], '../') !== false)"
            }]
        },
        "repair":"Repair suggestion: https://github.com/magicblack/maccms10/releases \nUpgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"eyoucms",
        "ps":"eyoucms 1.5.5~1.5.7 has multiple security vulnerabilities",
        "name":"eyoucms 1.5.1~1.5.4 has multiple security vulnerabilities",
        "determine":["data/conf/version.txt","application/api/controller/Uploadify.php","application/extra/extra_cache_key.php","application/admin/controller/Uploadify.php"],
        "version":{
            "type":"file",
            "file":"data/conf/version.txt",
            "regular":"(\\d+.\\d+.\\d+)",
            "regular_len":0,
            "vul_version":"1.5.5~1.5.7",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"application/common.php",
                "regular":"$login_errnum_key = 'adminlogin_'.md5('login_errnum_'.$admin_info['user_name']);"
            }]
        },
        "repair":"Repair suggestion: https://www.eyoucms.com/rizhi/ \nUpgrade eyoucms to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"4",
        "cms_name":"eyoucms",
        "ps":"eyoucms 1.5.1~1.5.4 has multiple high-risk security vulnerabilities, CNVD-2021-82431,CNVD-2021-82429,CNVD-2021-72772,CNVD-2021-51838,CNVD-2021-51836,CNVD-2021-41520,CNVD-2021-24745,,CNVD-2021-26007,CNVD-2021-26099,CNVD-2021-41520",
        "name":"eyoucms 1.5.1~1.5.4 has multiple high-risk security vulnerabilities, CNVD-2021-82431,CNVD-2021-82429,CNVD-2021-72772,CNVD-2021-51838,CNVD-2021-51836,CNVD-2021-41520,CNVD-2021-24745,,CNVD-2021-26007,CNVD-2021-26099,CNVD-2021-41520",
        "determine":["data/conf/version.txt","application/api/controller/Uploadify.php","application/extra/extra_cache_key.php","application/admin/controller/Uploadify.php"],
        "version":{
            "type":"file",
            "file":"data/conf/version.txt",
            "regular":"(\\d+.\\d+.\\d+)",
            "regular_len":0,
            "vul_version":"1.5.1~1.5.4",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"application/common.php",
                "regular":"$citysite_db->where(['domain'=>$s_arr[0]])->cache(true, EYOUCMS_CACHE_TIME, 'citysite')->count()"
            }]
        },
        "repair":"Repair suggestion: https://www.eyoucms.com/rizhi/ \nUpgrade eyoucms to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"4",
        "cms_name":"eyoucms",
        "ps":"eyoucms 1.4.7 has multiple high-risk security vulnerabilities, CNVD-2020-46317,CNVD-2020-49065,CNVD-2020-44394,CNVD-2020-44392,CNVD-2020-44391,CNVD-2020-47671,CNVD-2020-50721",
        "name":"eyoucms 1.4.7 has multiple high-risk security vulnerabilities, CNVD-2020-46317,CNVD-2020-49065,CNVD-2020-44394,CNVD-2020-44392,CNVD-2020-44391,CNVD-2020-47671,CNVD-2020-50721",
        "determine":["data/conf/version.txt","application/api/controller/Uploadify.php","application/extra/extra_cache_key.php","application/admin/controller/Uploadify.php"],
        "version":{
            "type":"file",
            "file":"data/conf/version.txt",
            "regular":"(\\d+.\\d+.\\d+)",
            "regular_len":0,
            "vul_version":"1.4.7~1.4.7",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"application/common.php",
                "regular":"function GetTagIndexRanking($limit = 5, $field = 'id, tag')"
            }]
        },
        "repair":"Repair suggestion: https://www.eyoucms.com/rizhi/ \nUpgrade eyoucms to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"4",
        "cms_name":"eyoucms",
        "ps":"eyoucms 1.4.6 has multiple high-risk security vulnerabilities, CNVD-2020-44116,CNVD-2020-32622,CNVD-2020-28132,CNVD-2020-28083,CNVD-2020-28064,CNVD-2020-33104",
        "name":"eyoucms 1.4.6 has multiple high-risk security vulnerabilities, CNVD-2020-44116,CNVD-2020-32622,CNVD-2020-28132,CNVD-2020-28083,CNVD-2020-28064,CNVD-2020-33104",
        "determine":["data/conf/version.txt","application/api/controller/Uploadify.php","application/extra/extra_cache_key.php","application/admin/controller/Uploadify.php"],
        "version":{
            "type":"file",
            "file":"data/conf/version.txt",
            "regular":"(\\d+.\\d+.\\d+)",
            "regular_len":0,
            "vul_version":"1.4.6~1.4.6",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"application/common.php",
                "regular":"preg_replace('#^(/[/\\w]+)?(/uploads/|/public/static/)#i'"
            }]
        },
        "repair":"Repair suggestion: https://www.eyoucms.com/rizhi/ \nUpgrade eyoucms to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"4",
        "cms_name":"eyoucms",
        "ps":"eyoucms 1.3.9~1.4.4 has multiple security vulnerabilities CNVD-2020-02271,CNVD-2020-02824,CNVD-2020-18735,CNVD-2020-18677,CNVD-2020-23229,CNVD-2020-23805,CNVD-2020-23820",
        "name":"eyoucms 1.3.9~1.4.4 has multiple security vulnerabilities CNVD-2020-02271,CNVD-2020-02824,CNVD-2020-18735,CNVD-2020-18677,CNVD-2020-23229,CNVD-2020-23805,CNVD-2020-23820",
        "determine":["data/conf/version.txt","application/api/controller/Uploadify.php","application/extra/extra_cache_key.php","application/admin/controller/Uploadify.php"],
        "version":{
            "type":"file",
            "file":"data/conf/version.txt",
            "regular":"(\\d+.\\d+.\\d+)",
            "regular_len":0,
            "vul_version":"1.3.9~1.4.4",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"application/common.php",
                "regular":"$TimingTaskRow = model('Weapp')->getWeappList('TimingTask');"
            }]
        },
        "repair":"Repair suggestion: https://www.eyoucms.com/rizhi/ \nUpgrade eyoucms to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"4",
        "cms_name":"eyoucms",
        "ps":"eyoucms 1.4.1 has command execution vulnerability",
        "name":"eyoucms 1.4.1 has command execution vulnerability",
        "determine":["data/conf/version.txt","application/api/controller/Uploadify.php","application/extra/extra_cache_key.php","application/admin/controller/Uploadify.php"],
        "version":{
            "type":"file",
            "file":"data/conf/version.txt",
            "regular":"(\\d+.\\d+.\\d+)",
            "regular_len":0,
            "vul_version":"1.4.1~1.4.1",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"application/route.php",
                "regular":"$weapp_route_file = 'plugins/route.php';"
            }]
        },
        "repair":"Repair suggestion: https://www.eyoucms.com/rizhi/ \nUpgrade eyoucms to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"eyoucms",
        "ps":"eyoucms<=1.3.8 has SQL injection, plugin upload vulnerability",
        "name":"eyoucms<=1.3.8 has SQL injection, plugin upload vulnerability",
        "determine":["data/conf/version.txt","application/api/controller/Uploadify.php","application/extra/extra_cache_key.php","application/admin/controller/Uploadify.php"],
        "version":{
            "type":"file",
            "file":"data/conf/version.txt",
            "regular":"(\\d+.\\d+.\\d+)",
            "regular_len":0,
            "vul_version":"1.0.0~1.3.8",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"core/library/think/template/taglib/Eyou.php",
                "regular":"$notypeid  = !empty($tag['notypeid']) ? $tag['notypeid'] : '';"
            }]
        },
        "repair":"Repair suggestion: https://www.eyoucms.com/rizhi/ \nUpgrade eyoucms to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"eyoucms",
        "ps":"eyoucms<=1.3.4 has back-end file upload vulnerability",
        "name":"eyoucms<=1.3.4 has back-end file upload vulnerability",
        "determine":["data/conf/version.txt","application/api/controller/Uploadify.php","application/extra/extra_cache_key.php","application/admin/controller/Uploadify.php"],
        "version":{
            "type":"file",
            "file":"data/conf/version.txt",
            "regular":"(\\d+.\\d+.\\d+)",
            "regular_len":0,
            "vul_version":"1.0.0~1.3.4",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"application/common.php",
                "regular":"include_once EXTEND_PATH.\"function.php\";"
            }]
        },
        "repair":"Repair suggestion: https://www.eyoucms.com/rizhi/ \nUpgrade eyoucms to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"eyoucms",
        "ps":"eyoucms 1.0 has arbitrary file upload vulnerability",
        "name":"eyoucms 1.0 has arbitrary file upload vulnerability",
        "determine":["data/conf/version.txt","application/api/controller/Uploadify.php","application/extra/extra_cache_key.php","application/admin/controller/Uploadify.php"],
        "version":{
            "type":"file",
            "file":"data/conf/version.txt",
            "regular":"(\\d+.\\d+.\\d+)",
            "regular_len":0,
            "vul_version":"1.0.0~1.1.0",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"application/api/controller/Uploadify.php",
                "regular":"This API interface is not currently used"
            }]
        },
        "repair":"Repair suggestion: https://www.eyoucms.com/rizhi/ \nUpgrade eyoucms to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"OceanCMS",
        "ps":"The version of OceanCMS is too low",
        "name":"The version of OceanCMS is too low",
        "determine":["data/admin/ver.txt","include/common.php","include/main.class.php","detail/index.php"],
        "version":{
            "type":"file",
            "file":"data/admin/ver.txt",
            "regular":"(\\d+.\\d+?|\\d+)",
            "regular_len":0,
            "vul_version":["6.28","6.54","7.2","8.4","8.5","8.6","8.7","8.8","8.9","9","9.1","9.2","9.3","9.4","9.5","9.6","9.7","9.8","9.9","9.91","9.92","9.93","9.94","9.96","9.97","9.98","9.99","10","10.1","10.2","10.3","10.4","10.5","10.6","10.7","10.8","10.9","11","11.1","11.2","11.3","11.4","11.5"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Repair suggestion: Upgrade to the latest version of OceanCMS https://www.seacms.net/p-549"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"OceanCMS",
        "ps":"OceanCMS <=9.95 has front-end RCE",
        "name":"OceanCMS <=9.95 has front-end RCE",
        "determine":["data/admin/ver.txt","include/common.php","include/main.class.php","detail/index.php"],
        "version":{
            "type":"file",
            "file":"data/admin/ver.txt",
            "regular":"(\\d+.\\d+?|\\d+)",
            "regular_len":0,
            "vul_version":["6.28","6.54","7.2","8.4","8.5","8.6","8.7","8.8","8.9","9","9.1","9.2","9.3","9.4","9.5","9.6","9.7","9.8","9.9","9.91","9.92","9.93","9.94"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"include/common.php",
                "regular":"'$jpurl='//'.$_SERVER['SERVER_NAME']"
            }]
        },
        "repair":"Repair suggestion: Upgrade to the latest version of OceanCMS https://www.seacms.net/p-549"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"ThinkCMF",
        "ps":"ThinkCMF CVE-2019-6713 vulnerability",
        "name":"ThinkCMF CVE-2019-6713",
        "determine":["public/index.php","app/admin/hooks.php","app/admin/controller/NavMenuController.php","simplewind/cmf/hooks.php"],
        "version":{
            "type":"file",
            "file":"public/index.php",
            "regular":"THINKCMF_VERSION.+'(\\d+.\\d+.\\d+)'",
            "regular_len":0,
            "vul_version":["5.0.190111","5.0.181231","5.0.181212","5.0.180901","5.0.180626","5.0.180525","5.0.180508"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"app/admin/validate/RouteValidate.php",
                "regular":"protected function checkUrl($value, $rule, $data)"
            }]
        },
        "repair":"Repair suggestion: 1. Modify the code https://github.com/thinkcmf/thinkcmf/commit/217b6f8ad77a2917634bb9dd9c1f4ccf2c4c2930\n2. Upgrade to the latest version https://github.com/thinkcmf/thinkcmf/releases/tag/5.0.1904193. Upgrade to 6.0 https://github.com/thinkcmf/thinkcmf/releases"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"ThinkCMF",
        "ps":"ThinkCMF templateFile remote code execution vulnerability",
        "name":"ThinkCMF templateFile remote code execution vulnerability",
        "determine":["simplewind/Core/ThinkPHP.php","index.php","data/conf/db.php","application/Admin/Controller/NavcatController.class.php","application/Comment/Controller/WidgetController.class.php"],
        "version":{
            "type":"file",
            "file":"index.php",
            "regular":"THINKCMF_VERSION.+(\\d+.\\d+.\\d+)'",
            "regular_len":0,
            "vul_version":"1.6.0~2.2.2",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"application/Comment/Controller/WidgetController.class.php",
                "regular":"protected function display("
            }]
        },
        "repair":"Repair suggestion: 1. Modify the code https://gitee.com/thinkcmf/ThinkCMFX/commit/559b868283bc491cf858d2f85bcd5b6cfa425d63\n2. Upgrade to the latest version https://gitee.com/thinkcmf/ThinkCMFX/releases/X2.2.43. Upgrade to ThinkCMF5.X or ThinkCMF6.X"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"zfaka",
        "ps":"zfaka has SQL injection vulnerability",
        "name":"zfaka has SQL injection vulnerability",
        "determine":["application/init.php","application/function/F_Network.php","application/controllers/Error.php","application/modules/Admin/controllers/Profiles.php"],
        "version":{
            "type":"file",
            "file":"application/init.php",
            "regular":"VERSION.+'(\\d+.\\d+.\\d+)'",
            "regular_len":0,
            "vul_version":"1.0.0~1.4.4",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"application/function/F_Network.php",
                "regular":"if(filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4"
            }]
        },
        "repair":"Repair suggestion:\nhttps://github.com/zlkbdotnet/zfaka/commit/f0f504528347a758fc34fb4b8dbc69377b099b8e?branch=f0f504528347a758fc34fb4b8dbc69377b099b8e&diff=split\n Or upgrade to 1.4.5"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"dedecms",
        "ps":"dedecms 20210719 security update",
        "name":"dedecms 20210719 security update",
        "determine":["data/admin/ver.txt","data/common.inc.php","dede/shops_operations_userinfo.php","member/edit_space_info.php"],
        "version":{
            "type":"file",
            "file":"data/admin/ver.txt",
            "regular":"(\\d+)",
            "regular_len":0,
            "vul_version":["20180109"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"include/dedemodule.class.php",
                "regular":"if(preg_match(\"#[^a-z]+(eval|assert)[\\s]*[(]#i\""
            }]
        },
        "repair":"Repair suggestion:https://www.dedecms.com/package.html?t=1626652800\n You can also update in the back-end"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"dedecms",
        "ps":"dedecms 20220125 security update",
        "name":"dedecms 20220125 security update",
        "determine":["data/admin/ver.txt","data/common.inc.php","dede/shops_operations_userinfo.php","member/edit_space_info.php"],
        "version":{
            "type":"file",
            "file":"data/admin/ver.txt",
            "regular":"(\\d+)",
            "regular_len":0,
            "vul_version":["20180109","20220325","20210201","20210806"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"include/downmix.inc.php",
                "regular":"Shanghai Zhuozhuo Network Technology Co.,Ltd"
            }]
        },
        "repair":"Repair suggestion:https://www.dedecms.com/package.html?t=1643068800\n You can also update in the back-end"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"dedecms",
        "ps":"dedecms 20220218 security update",
        "name":"dedecms 20220218 security update",
        "determine":["data/admin/ver.txt","data/common.inc.php","dede/shops_operations_userinfo.php","member/edit_space_info.php"],
        "version":{
            "type":"file",
            "file":"data/admin/ver.txt",
            "regular":"(\\d+)",
            "regular_len":0,
            "vul_version":["20180109","20220325","20210201","20210806"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"dede/file_manage_control.php",
                "regular":"phpinfo,eval,assert,exec,passthru,shell_exec,system,proc_open,popen"
            }]
        },
        "repair":"Repair suggestion:https://www.dedecms.com/package.html?t=1645142400\n You can also update in the back-end"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"dedecms",
        "ps":"dedecms 20220310 security update",
        "name":"dedecms 20220310 security update",
        "determine":["data/admin/ver.txt","data/common.inc.php","dede/shops_operations_userinfo.php","member/edit_space_info.php"],
        "version":{
            "type":"file",
            "file":"data/admin/ver.txt",
            "regular":"(\\d+)",
            "regular_len":0,
            "vul_version":["20180109","20220325","20210201","20210806"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"dede/file_manage_control.php",
                "regular":"phpinfo,eval,assert,exec,passthru,shell_exec,system,proc_open,popen"
            }]
        },
        "repair":"Repair suggestion:https://www.dedecms.com/package.html?t=1646870400\n You can also update in the back-end"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"dedecms",
        "ps":"dedecms 20220325 security update",
        "name":"dedecms 20220325 security update",
        "determine":["data/admin/ver.txt","data/common.inc.php","dede/shops_operations_userinfo.php","member/edit_space_info.php"],
        "version":{
            "type":"file",
            "file":"data/admin/ver.txt",
            "regular":"(\\d+)",
            "regular_len":0,
            "vul_version":["20180109","20220325","20210201","20210806"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"plus/mytag_js.php",
                "regular":"phpinfo,eval,assert,exec,passthru,shell_exec,system,proc_open,popen"
            }]
        },
        "repair":"Repair suggestion:https://www.dedecms.com/package.html?t=1648166400\n You can also update in the back-end"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"dedecms",
        "ps":"dedecms has member registration function enabled",
        "name":"dedecms has member registration function enabled",
        "determine":["data/admin/ver.txt","data/common.inc.php","dede/shops_operations_userinfo.php","member/edit_space_info.php"],
        "version":{
            "type":"file",
            "file":"data/admin/ver.txt",
            "regular":"(\\d+)",
            "regular_len":0,
            "vul_version":["20180109","20220325","20210201","20210806"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"phpshell",
            "file":[{
                "file":"member/get_user_cfg_mb_open.php",
                "phptext":"<?php require_once(dirname(__FILE__).'/../include/common.inc.php');echo 'start'.$cfg_mb_open.'end';?>",
                "regular":"start(\\w)end",
                "reulst_type":"str",
                "result":"startYend"
            }]
        },
        "repair":"Repair suggestion:https://www.dedecms.com/download#changelog\n Or upgrade in the back-end to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"dedecms",
        "ps":"dedecms 20220708 security update",
        "name":"dedecms 20220708 security and functional update",
        "determine":["data/admin/ver.txt","data/common.inc.php","dede/shops_operations_userinfo.php","member/edit_space_info.php"],
        "version":{
            "type":"file",
            "file":"data/admin/ver.txt",
            "regular":"(\\d+)",
            "regular_len":0,
            "vul_version":["20220520","20220612","20220627"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"phpshell",
            "file":[{
                "file":"dede/login.php",
                "regular":"else if($res==-1)"
            }]
        },
        "repair":"Repair suggestion: It is recommended to close the member registration function in the back-end"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"dedecms",
        "ps":"dedecms 20220803 security update",
        "name":"dedecms 20220803 security and functional update",
        "determine":["data/admin/ver.txt","data/common.inc.php","dede/shops_operations_userinfo.php","member/edit_space_info.php"],
        "version":{
            "type":"file",
            "file":"data/admin/ver.txt",
            "regular":"(\\d+)",
            "regular_len":0,
            "vul_version":["20220708"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"dede/login.php",
                "regular":"preg_replace(\"/[^0-9a-zA-Z_@!\\.-]/\", '', $userid);"
            }]
        },
        "repair":"Repair suggestion: Install the update patch https://www.dedecms.com/download#changelog\n Or upgrade in the back-end to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"MetInfo",
        "ps":"MetInfo 7.5.0 has SQL injection vulnerability",
        "name":"MetInfo7.5.0 has SQL injection vulnerability",
        "determine":["cache/config/config_metinfo.php","app/system/entrance.php","app/system/databack/admin/index.class.php","cache/config/app_config_metinfo.php"],
        "version":{
            "type":"file",
            "file":"cache/config/config_metinfo.php",
            "regular":"value.+'(\\d+.\\d+.\\d+)'",
            "vul_version":"7.5.0~7.5.0",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Vulnerability reference:https://www.metinfo.cn/log/ It is recommended to upgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"MetInfo",
        "ps":"MetInfo 7.3.0 has SQL injection vulnerability, XSS vulnerability",
        "name":"MetInfo 7.3.0 has SQL injection vulnerability, XSS vulnerability",
        "determine":["app/system/entrance.php","app/system/admin/admin/index.class.php","app/system/admin/admin/templates/admin_add.php"],
        "version":{
            "type":"file",
            "file":"app/system/entrance.php",
            "regular":"SYS_VER.+'(\\d+.\\d+.\\d+)'",
            "vul_version":"7.3.0~7.3.0",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Vulnerability reference:https://www.metinfo.cn/log/ It is recommended to upgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"MetInfo",
        "ps":"MetInfo 7.2.0 has SQL injection vulnerability, XSS vulnerability",
        "name":"MetInfo 7.2.0 has SQL injection vulnerability, XSS vulnerability",
        "determine":["app/system/entrance.php","app/system/admin/admin/index.class.php","app/system/admin/admin/templates/admin_add.php"],
        "version":{
            "type":"file",
            "file":"app/system/entrance.php",
            "regular":"SYS_VER.+'(\\d+.\\d+.\\d+)'",
            "vul_version":"7.2.0~7.2.0",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Vulnerability reference:https://www.metinfo.cn/log/ It is recommended to upgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"MetInfo",
        "ps":"MetInfo 7.1.0 has file upload vulnerability, SQL injection vulnerability, XSS vulnerability",
        "name":"MetInfo 7.1.0 has file upload vulnerability, SQL injection vulnerability, XSS vulnerability",
        "determine":["app/system/entrance.php","app/system/admin/admin/index.class.php","app/system/admin/admin/templates/admin_add.php"],
        "version":{
            "type":"file",
            "file":"app/system/entrance.php",
            "regular":"SYS_VER.+'(\\d+.\\d+.\\d+)'",
            "vul_version":"7.1.0~7.1.0",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Vulnerability reference:https://www.metinfo.cn/log/ It is recommended to upgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"MetInfo",
        "ps":"MetInfo 7.0.0 has SQL injection vulnerability",
        "name":"MetInfo7.0.0 has SQL injection vulnerability",
        "determine":["app/system/entrance.php","app/system/admin/admin/index.class.php","app/system/admin/admin/templates/admin_add.php"],
        "version":{
            "type":"file",
            "file":"app/system/entrance.php",
            "regular":"SYS_VER.+'(\\d+.\\d+.\\d+)'",
            "vul_version":"7.0.0~7.0.0",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Vulnerability reference:https://www.metinfo.cn/log/ It is recommended to upgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"MetInfo",
        "ps":"MetInfo 6.1.2 has SQL injection vulnerability",
        "name":"MetInfo 6.1.2 has SQL injection vulnerability",
        "determine":["app/system/entrance.php","app/system/admin/admin/templates/admin_add.php"],
        "version":{
            "type":"file",
            "file":"app/system/entrance.php",
            "regular":"SYS_VER.+'(\\d+.\\d+.\\d+)'",
            "vul_version":"6.1.2~6.1.2",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Vulnerability reference:https://www.metinfo.cn/log/ It is recommended to upgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"MetInfo",
        "ps":"MetInfo 6.1.1 has a known back-end permission that can obtain webshell vulnerability",
        "name":"MetInfo 6.1.1 has a known back-end permission that can obtain webshell vulnerability",
        "determine":["app/system/entrance.php","app/system/admin/admin/templates/admin_add.php"],
        "version":{
            "type":"file",
            "file":"app/system/entrance.php",
            "regular":"SYS_VER.+'(\\d+.\\d+.\\d+)'",
            "vul_version":"6.1.1~6.1.1",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Vulnerability reference:https://www.metinfo.cn/log/ It is recommended to upgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"emlog",
        "ps":"The version of emlog is too low, it is recommended to upgrade to the Pro version",
        "name":"The version of emlog is too low, it is recommended to upgrade to the Pro version",
        "determine":["include/lib/option.php","admin/views/template_install.php","include/lib/checkcode.php","include/controller/author_controller.php"],
        "version":{
            "type":"file",
            "file":"include/lib/option.php",
            "regular":"EMLOG_VERSION.+'(\\d+.\\d+.\\d+)'",
            "vul_version":"5.3.1~6.0.0",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Vulnerability reference:https://www.emlog.net/docs/#/531toPro"
    },
    {
        "cms_list":[],
        "dangerous":"1",
        "cms_name":"EmpireCMS",
        "ps":"EmpireCMs7.0 back-end XSS vulnerability",
        "name":"EmpireCMs7.0 back-end XSS vulnerability",
        "determine":["e/class/EmpireCMS_version.php","e/search/index.php","e/member/EditInfo/index.php","e/ViewImg/index.html"],
        "version":{
            "type":"file",
            "file":"e/class/EmpireCMS_version.php",
            "regular":"EmpireCMS_VERSION.+'(\\d+.\\d+)'",
            "vul_version":"7.0~7.0",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Vulnerability reference:/e/admin/openpage/AdminPage.php?ehash_f9Tj7=ZMhwowHjtSwqyRuiOylK&mainfile=javascript:alert(1)"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"EmpireCMS",
        "ps":"EmpireCMs6.0~7.5 back-end code execution",
        "name":"EmpireCMs6.0~7.5 back-end code execution",
        "determine":["e/class/EmpireCMS_version.php","e/search/index.php","e/member/EditInfo/index.php","e/ViewImg/index.html"],
        "version":{
            "type":"file",
            "file":"e/class/EmpireCMS_version.php",
            "regular":"EmpireCMS_VERSION.+'(\\d+.\\d+)'",
            "vul_version":"6.0~7.5",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Vulnerability reference:https://blog.csdn.net/ws13129/article/details/90071260 The official has no repair plan yet"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"EmpireCMS",
        "ps":"EmpireCMs6.0~7.5 back-end model import code execution",
        "name":"EmpireCMs6.0~7.5 back-end model import code execution",
        "determine":["e/class/EmpireCMS_version.php","e/search/index.php","e/member/EditInfo/index.php","e/ViewImg/index.html"],
        "version":{
            "type":"file",
            "file":"e/class/EmpireCMS_version.php",
            "regular":"EmpireCMS_VERSION.+'(\\d+.\\d+)'",
            "vul_version":"6.0~7.5",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Vulnerability reference:https://blog.csdn.net/ws13129/article/details/90071260 The official has no repair plan yet"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"discuz",
        "ps":"The utility component of Discuz is accessible externally",
        "name":"The utility component of Discuz is accessible externally",
        "determine":["uc_client/client.php","uc_server/lib/uccode.class.php","uc_server/model/version.php","source/discuz_version.php"],
        "version":{
            "type":"single_file",
            "file":"utility/convert/index.php",
            "regular":"DISCUZ_RELEASE.+'(\\d+)'",
            "regular_len":0,
            "vul_version":["1"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"single_file",
            "file":[{
                "file":"utility/convert/index.php",
                "regular":"$source = getgpc('source') ? getgpc('source') : getgpc('s');"
            }]
        },
        "repair":"Repair vulnerability reference delete the utility directory"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"discuz",
        "ps":"Discuz mail authentication entry CSRF and time limit can be bypassed vulnerability",
        "name":"Discuz mail authentication entry CSRF and time limit can be bypassed vulnerability",
        "determine":["uc_client/client.php","uc_server/lib/uccode.class.php","uc_server/model/version.php","source/discuz_version.php"],
        "version":{
            "type":"file",
            "file":"source/discuz_version.php",
            "regular":"DISCUZ_RELEASE.+'(\\d+)'",
            "regular_len":0,
            "vul_version":["20210816","20210630","20210520","20210320","20210119","20200818","20191201","20190917"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"source/admincp/admincp_setting.php",
                "regular":"showsetting('setting_permissions_mailinterval', 'settingnew[mailinterval]', $setting['mailinterval'], 'text');"
            }]
        },
        "repair":"Repair vulnerability referencehttps://gitee.com/Discuz/DiscuzX/pulls/1276/commits"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"discuz",
        "ps":"Discuz error reporting injection SQL",
        "name":"Discuz error reporting injection SQL",
        "determine":["uc_client/client.php","uc_server/lib/uccode.class.php","uc_server/model/version.php","source/discuz_version.php"],
        "version":{
            "type":"file",
            "file":"source/discuz_version.php",
            "regular":"DISCUZ_RELEASE.+'(\\d+)'",
            "regular_len":0,
            "vul_version":["20211124","20211022","20210926","20210917","20210816","20210630","20210520","20210320","20210119","20200818","20191201","20190917"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"api/uc.php",
                "regular":"if($len > 22 || $len < 3 || preg_match(\"/\\s+|^c:\\con\\con|[%,\\*\"\\s\\<\\>\\&\\(\\)']/is\", $get['newusername']))"
            }]
        },
        "repair":"Repair vulnerability referencehttps://gitee.com/Discuz/DiscuzX/pulls/1349"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"discuz",
        "ps":"Discuz backup recovery function executes arbitrary SQL vulnerability",
        "name":"Discuz backup recovery function executes arbitrary SQL vulnerability",
        "determine":["uc_client/client.php","uc_server/lib/uccode.class.php","uc_server/model/version.php","source/discuz_version.php"],
        "version":{
            "type":"file",
            "file":"source/discuz_version.php",
            "regular":"DISCUZ_RELEASE.+'(\\d+)'",
            "regular_len":0,
            "vul_version":["20211231","20211124","20211022","20210926","20210917","20210816","20210630","20210520","20210320","20210119","20200818","20191201","20190917"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"api/db/dbbak.php",
                "regular":"if(!preg_match('/^backup_(\\d+)_\\w+$/', $get['sqlpath']) || !preg_match('/^\\d+_\\w+\\-(\\d+).sql$/', $get['dumpfile']))"
            }]
        },
        "repair":"Repair vulnerability referencehttps://gitee.com/Discuz/DiscuzX/releases/v3.4-20220131"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"laysns",
        "ps":"laysns2.2.0 back-end code execution vulnerability",
        "name":"laysns2.2.0 back-end code execution vulnerability",
        "determine":["extend/qqconnect/QC.php","runtime/cache/eemcG/a6/47c3e9699ec0be2d4eed3d9f78a26b.php","install/laysns.sql"],
        "version":{
            "type":"file",
            "file":"application/index/controller/Index.php",
            "regular":"version'] = '(\\d+.\\d+.\\d+) version",
            "vul_version":["2.2.0"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"laysns2.2.0 has back-end code execution vulnerability, referencehttps://www.bbsmax.com/A/obzbLq815E/ \nRepair suggestion: Use version 4.0 or higherhttp://bbs.laysns.cn/cate/release"
    },
    {
        "cms_list":["laysns","maccms10"],
        "dangerous":"3",
        "cms_name":"Thinkphp",
        "ps":"Thinkphp5.0.15 SQL injection vulnerability",
        "name":"Thinkphp5.0.15 SQL injection vulnerability",
        "determine":["thinkphp/base.php","thinkphp/library/think/App.php","thinkphp/library/think/Request.php"],
        "version":{
            "type":"file",
            "file":"thinkphp/base.php",
            "regular":"THINK_VERSION.+(\\d+.\\d+.\\d+)",
            "vul_version":"5.0.13~5.0.15",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"thinkphp/library/think/db/Builder.php",
                "regular":"if ($key == $val[1]) {"
            }]
        },
        "repair":"Repair vulnerabilityhttps://github.com/top-think/framework/commit/363fd4d90312f2cfa427535b7ea01a097ca8db1b"
    },
    {
        "cms_list":["laysns","maccms10"],
        "dangerous":"3",
        "cms_name":"Thinkphp",
        "ps":"Thinkphp5.0.10 SQL injection vulnerability",
        "name":"Thinkphp5.0.10 SQL injection vulnerability",
        "determine":["thinkphp/base.php","thinkphp/library/think/App.php","thinkphp/library/think/Request.php"],
        "version":{
            "type":"file",
            "file":"thinkphp/base.php",
            "regular":"THINK_VERSION.+(\\d+.\\d+.\\d+)",
            "vul_version":"5.0.10~5.0.10",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"thinkphp/library/think/Request.php",
                "regular":"preg_match('/^(EXP|NEQ|GT|EGT|LT|ELT|OR|XOR|LIKE|NOTLIKE|NOT LIKE|NOT BETWEEN|NOTBETWEEN|BETWEEN|NOTIN|NOT IN|IN)$/i'"
            }]
        },
        "repair":"Repair vulnerabilityhttps://github.com/top-think/framework/commit/495020b7b0c16de40f20b08f2ab3be0a2b816b96"
    },
    {
        "cms_list":["laysns","maccms10"],
        "dangerous":"3",
        "cms_name":"Thinkphp",
        "ps":"Thinkphp5.0.0 to Thinkphp5.0.21 SQL injection vulnerability",
        "name":"Thinkphp5.0.21 SQL injection vulnerability",
        "determine":["thinkphp/base.php","thinkphp/library/think/App.php","thinkphp/library/think/Request.php"],
        "version":{
            "type":"file",
            "file":"thinkphp/base.php",
            "regular":"THINK_VERSION.+(\\d+.\\d+.\\d+)",
            "vul_version":"5.0.0~5.0.21",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"thinkphp/library/think/db/builder/Mysql.php",
                "regular":"if ($strict && !preg_match('/^[\\w\\.\\*]+$/', $key))"
            }]
        },
        "repair":"Repair vulnerabilityhttps://github.com/top-think/framework/commit/8652c83ea10661483217c4088b582b9f05b90c20#diff-680218f330b44eb8db590f77c9307503cd312225c5ada4dbff65b9af382498bb"
    },
    {
        "cms_list":["laysns","maccms10"],
        "dangerous":"3",
        "cms_name":"Thinkphp",
        "ps":"Thinkphp5.0.18 file inclusion vulnerability",
        "name":"Thinkphp5.0.18 file inclusion vulnerability",
        "determine":["thinkphp/base.php","thinkphp/library/think/App.php","thinkphp/library/think/Request.php"],
        "version":{
            "type":"file",
            "file":"thinkphp/base.php",
            "regular":"THINK_VERSION.+(\\d+.\\d+.\\d+)",
            "vul_version":"5.0.0~5.0.18",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"thinkphp/library/think/template/driver/File.php",
                "regular":"$this->cacheFile = $cacheFile;"
            }]
        },
        "repair":"Repair vulnerabilityhttps://github.com/top-think/framework/commit/e255100c7f162c48a22f1c2bf0890469f54f061b#diff-89dd11f3d7c96572fd8218c6566241bb206b77d17220fa569a35d45cda7b5f59"
    },
    {
        "cms_list":["laysns","maccms10"],
        "dangerous":"4",
        "cms_name":"Thinkphp",
        "ps":"Thinkphp5.0.10 remote code execution",
        "name":"Thinkphp5.0.10 remote code execution",
        "determine":["thinkphp/base.php","thinkphp/library/think/App.php","thinkphp/library/think/Request.php"],
        "version":{
            "type":"file",
            "file":"thinkphp/base.php",
            "regular":"THINK_VERSION.+(\\d+.\\d+.\\d+)",
            "vul_version":"5.0.0~5.0.10",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"thinkphp/library/think/App.php",
                "regular":"$data   = \"<?php\n//\" . sprintf('%012d', $expire) . \"\n exit();?>;"
            }]
        },
        "repair":"Repair vulnerability referencehttps://github.com/top-think/framework/commit/a217d88e38a0ec2dd33ba9d5fd53ac509f93c91a#diff-c945c42842520443a3b7bdd49df3a6ca5df44a07e9a957d85ca1475ea74f8564"
    },
    {
        "cms_list":["laysns","maccms10"],
        "dangerous":"4",
        "cms_name":"Thinkphp",
        "ps":"Thinkphp5.0.x~5.0.23 remote code execution",
        "name":"Thinkphp5.0.x~5.0.23 remote code execution",
        "determine":["thinkphp/base.php","thinkphp/library/think/App.php","thinkphp/library/think/Request.php"],
        "version":{
            "type":"file",
            "file":"thinkphp/base.php",
            "regular":"THINK_VERSION.+(\\d+.\\d+.\\d+)",
            "vul_version":["5.0.23"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"thinkphp/library/think/Request.php",
                "regular":"$method = strtoupper($_POST[Config::get('var_method')]);"
            }]
        },
        "repair":"Repair vulnerability referencehttps://github.com/top-think/framework/commit/4a4b5e64fa4c46f851b4004005bff5f3196de003"
    },
    {
        "cms_list":["laysns","maccms10"],
        "dangerous":"4",
        "cms_name":"Thinkphp",
        "ps":"Thinkphp5.0.x~5.0.22 remote code execution",
        "name":"Thinkphp5.0.x~5.0.22 remote code execution",
        "determine":["thinkphp/base.php","thinkphp/library/think/App.php","thinkphp/library/think/Request.php"],
        "version":{
            "type":"file",
            "file":"thinkphp/base.php",
            "regular":"THINK_VERSION.+(\\d+.\\d+.\\d+)",
            "vul_version":"5.0.0~5.0.23",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"thinkphp/library/think/App.php",
                "regular":"(!preg_match('/^[A-Za-z](\\w|\\.)*$/', $controller))"
            }]
        },
        "repair":"Repair vulnerability referencehttps://blog.thinkphp.cn/869075"
    },
    {
        "cms_list":["laysns","maccms10"],
        "dangerous":"4",
        "cms_name":"Thinkphp",
        "ps":"Thinkphp5.1.x~5.1.30 remote code execution",
        "name":"Thinkphp5.1.x~5.1.30 remote code execution",
        "determine":["thinkphp/base.php","thinkphp/library/think/App.php","thinkphp/library/think/Request.php"],
        "version":{
            "type":"file",
            "file":"thinkphp/base.php",
            "regular":"THINK_VERSION.+(\\d+.\\d+.\\d+)",
            "vul_version":"5.1.0~5.1.30",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"thinkphp/library/think/route/dispatch/Url.php",
                "regular":"($controller && !preg_match('/^[A-Za-z](\\w|\\.)*$/', $controller))"
            }]
        },
        "repair":"Repair vulnerability referencehttps://blog.thinkphp.cn/869075"
},{
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"Wordpress",
        "ps":"CVE-2022–21661 Wordpress SQL injection",
        "name":"CVE-2022–21661 Wordpress SQL injection",
        "determine":["wp-includes/version.php","wp-settings.php","wp-comments-post.php","wp-includes/class-wp-hook.php"],
        "version":{
            "type":"file",
            "file":"wp-includes/version.php",
            "regular":"wp_version.+(\\d+.\\d+.\\d+)",
            "vul_version":"4.1.0~5.8.2",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"wp-includes/class-wp-tax-query.php",
                "regular":"if ( 'slug' === $query['field'] || 'name' === $query['field'] )"
            }]
        },
        "repair":"For the fix, refer to https://wordpress.org/news/2022/01/wordpress-5-8-3-security-release"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"Z-BlogPHP",
        "ps":"Z-BlogPHP 1.5.1, 1.5.2 have multiple high-risk vulnerabilities CNVD-2020-51425, CNVD-2019-43601",
        "name":"Z-BlogPHP 1.5.1, 1.5.2 have multiple high-risk vulnerabilities CNVD-2020-51425, CNVD-2019-43601",
        "determine":["zb_system/function/c_system_version.php"],
        "version":{
            "type":"file",
            "file":"zb_system/function/c_system_version.php",
            "regular":"ZC_VERSION_COMMIT', '(.*)'",
            "vul_version":["1740","1935"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Z-BlogPHP 1.5.1, 1.5.2 have multiple high-risk vulnerabilities CNVD-2020-51425, CNVD-2019-43601, CNVD-2019-27264, CNVD-2019-12772, CVE-2018-19463\nRepair suggestion: It is recommended to upgrade to version 1.7 or higher"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"jizhicms",
        "ps":"jizhicms1.6.6 has multiple front-end SQL injection vulnerabilities",
        "name":"jizhicms1.6.6 has multiple front-end SQL injection",
        "determine":["install/db.php","FrPHP/Fr.php","A/c/CommonController.php"],
        "version":{
            "type":"file",
            "file":"install/db.php",
            "regular":"'web_version','System version number', NULL,'0','(\\d+.\\d+.\\d+)'",
            "vul_version":["1.6.6"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"jizhicms1.6.6 front-end has SQL injection vulnerabilities, refer to:https://blog.csdn.net/qq_35733751/article/details/117871036 \nRepair suggestion: Use version 2.4.5 or higherhttps://github.com/Cherry-toto/jizhicms/releases"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"jizhicms",
        "ps":"jizhicms2.2.6~2.2.8 back-end file upload vulnerability",
        "name":"jizhicms2.2.6~2.2.8 back-end file upload vulnerability",
        "determine":["install/db.php","frphp/fr.php","app/admin/c/AdminController.php"],
        "version":{
            "type":"file",
            "file":"install/db.php",
            "regular":"'System version number','The version number is built-in in the system, do not change it','0','(\\d+.\\d+.\\d+)'",
            "vul_version":"2.2.6~2.2.8",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"jizhicms2.2.6~2.2.8 has back-end file upload vulnerability, refer to:https://cn-sec.com/archives/1358817.html \nRepair suggestion: 1. Use version 2.4.5 or higherhttps://github.com/Cherry-toto/jizhicms/releases\n2. Delete the plugin upload function or set validation for the source address of the downloaded plugin"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"jizhicms",
        "ps":"jizhicms1.9.4, 1.9.5 have multiple vulnerabilities CNVD-2021-52075, CNVD-2021-49121",
        "name":"jizhicms1.9.4, 1.9.5 have multiple vulnerabilities CNVD-2021-52075, CNVD-2021-49121",
        "determine":["install/db.php","frphp/fr.php","app/admin/c/AdminController.php"],
        "version":{
            "type":"file",
            "file":"install/db.php",
            "regular":"'System version number','The version number is built-in in the system, do not change it','0','(\\d+.\\d+.\\d+)'",
            "vul_version":["1.9.4","1.9.5"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"jizhicms1.9.4, 1.9.5 have multiple vulnerabilities CNVD-2021-52075, CNVD-2021-49121, CNVD-2021-40161, CNVD-2021-43996, CNVD-2021-34464, CNVD-2021-25003 \nRepair suggestion: Use version 2.4.5 or higherhttps://github.com/Cherry-toto/jizhicms/releases"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"ShopXO",
        "ps":"ShopXO 1.9.3~2.0.0 arbitrary file read vulnerability",
        "name":"ShopXO 1.9.3~2.0.0 arbitrary file read vulnerability",
        "determine":["public/core.php","application/admin/controller/Common.php","application/api/controller/Banner.php"],
        "version":{
            "type":"file",
            "file":"public/core.php",
            "regular":"APPLICATION_VERSION', 'v(\\d+.\\d+.\\d+)'",
            "vul_version":"1.9.3~2.0.0",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"extend/base/Qrcode.php",
                "regular":"if(!in_array(GetUrlHost($url), $domain_arr))"
            }]
        },
        "repair":"ShopXO 1.9.3~2.0.0 has front-end arbitrary file read vulnerability, refer to:https://cn-sec.com/archives/389653.html \nIt is recommended to upgrade to version 2.3.2 or higherhttps://github.com/gongfuxiang/shopxo/tags"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"ShopXO",
        "ps":"ShopXO 1.6.0 has multiple high-risk vulnerabilities CNVD-2019-29643, CNVD-2019-30354",
        "name":"ShopXO 1.6.0 has multiple high-risk vulnerabilities CNVD-2019-29643, CNVD-2019-30354",
        "determine":["public/core.php","application/admin/controller/Common.php","application/api/controller/Banner.php"],
        "version":{
            "type":"file",
            "file":"public/core.php",
            "regular":"APPLICATION_VERSION', 'v(\\d+.\\d+.\\d+)'",
            "vul_version":["1.6.0"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"ShopXO 1.6.0 has multiple high-risk vulnerabilities CNVD-2019-29643, CNVD-2019-30354, CNVD-2019-37688, CNVD-2019-37687 \nIt is recommended to upgrade to version 2.3.2 or higherhttps://github.com/gongfuxiang/shopxo/tags"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"HYBBS",
        "ps":"HYBBS 2.3.2 has multiple high-risk vulnerabilities CNVD-2021-32176, CNVD-2021-32178",
        "name":"HYBBS 2.3.2 has multiple high-risk vulnerabilities CNVD-2021-32176, CNVD-2021-32178",
        "determine":["HY/HYPHP.php","/HY/Lib/Cache/Apc.php","Plugin/hy_editor/inc.php"],
        "version":{
            "type":"file",
            "file":"index.php",
            "regular":"'HYBBS_V'\t\t\t,'(\\d+.\\d+.\\d+)'",
            "vul_version":["2.3.2"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"HYBBS 2.3.2 has multiple high-risk vulnerabilities CNVD-2021-32176, CNVD-2021-32178, CNVD-2021-30404, CNVD-2021-30405, CNVD-2021-16404\nVulnerability reference:https://xz.aliyun.com/t/10072#toc-3 The official party has not yet provided a fix, you can pay attention to the official forumhttp://bbs.hyphp.cn/"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"ecshop",
        "ps":"ecshop2.7.2~2.7.3 front-end code execution, SQL injection vulnerability CNVD-2020-46157",
        "name":"ecshop2.7.2~2.7.3 front-end code execution, SQL injection vulnerability CNVD-2020-46157",
        "determine":["upload/includes/cls_ecshop.php","upload/admin/check_file_priv.php"],
        "version":{
            "type":"file",
            "file":"upload/includes/cls_ecshop.php",
            "regular":"define\\('VERSION', 'v(\\d+.\\d+.\\d+)'",
            "vul_version":["2.7.2","2.7.3"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"upload/includes/lib_insert.php",
                "regular":"$arr['num'] = intval($arr['num']);"
            }]
        },
        "repair":"ecshop2.7.2~2.7.3 has front-end code execution, SQL injection vulnerability CNVD-2020-46157, refer to:https://paper.seebug.org/695/#_6\nRepair suggestion: Use version 4.1 or higherhttps://www.ecshop.com/"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"ecshop",
        "ps":"ecshop4.0.6 SQL injection vulnerability",
        "name":"ecshop4.0.6 SQL injection vulnerability",
        "determine":["html/includes/cls_ecshop.php","html/admin/check_file_priv.php"],
        "version":{
            "type":"file",
            "file":"html/includes/cls_ecshop.php",
            "regular":"define\\('VERSION', 'v(\\d+.\\d+.\\d+)'",
            "vul_version":["4.0.6"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Repair suggestion: Use version 4.1 or higherhttps://www.ecshop.com/"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"schoolCMS",
        "ps":"SchoolCMS2.3.1 has multiple vulnerabilities CNVD-2020-23570, CNVD-2019-41072",
        "name":"SchoolCMS2.3.1 has multiple vulnerabilities CNVD-2020-23570, CNVD-2019-41072",
        "determine":["Application/Admin/Controller/TeacherController.class.php","Application/Common/Conf/config.php","ThinkPHP/Common/functions.php"],
        "version":{
            "type":"file",
            "file":"Application/Common/Lang/zh-cn.php",
            "regular":"'common_application_ver'\t\t\t=>\t'v(\\d+.\\d+.\\d+)'",
            "vul_version":["2.3.1"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"SchoolCMS2.3.1 has multiple vulnerabilities CNVD-2020-23570, CNVD-2019-41072, CNVD-2019-35030, CNVD-2019-07678, CNVD-2019-08724, CNVD-2019-05333\nPay attention to the official update informationhttps://gitee.com/zongzhige/schoolcms"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"phpcms",
        "ps":"phpcms9.6.0 front-end file upload vulnerability",
        "name":"phpcms9.6.0 front-end file upload vulnerability",
        "determine":["phpcms/modules/attachment/attachments.php","phpcms/libs/classes/push_factory.class.php","caches/caches_commons/caches_data/position.cache.php"],
        "version":{
            "type":"file",
            "file":"caches/configs/version.php",
            "regular":"'pc_version' => 'V(\\d+.\\d+.\\d+)'",
            "vul_version":["9.6.0"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"phpcms/libs/classes/attachment.class.php",
                "regular":"if(!preg_match(\"/($ext)/is\",$filename)"
            }]
        },
        "repair":"phpcms9.6.0 has front-end file upload vulnerability, refer to:https://xz.aliyun.com/t/5730#toc-0 \nRepair suggestion: Upgrade to the latest versionhttps://www.phpcmsv9.cn/index.html#"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"phpcms",
        "ps":"phpcms9.6.3 has multiple high-risk vulnerabilities CNVD-2017-07975, CNVD-2017-10421",
        "name":"phpcms9.6.3 has multiple high-risk vulnerabilities CNVD-2017-07975, CNVD-2017-10421",
        "determine":["phpcms/modules/attachment/attachments.php","phpcms/libs/classes/push_factory.class.php","caches/caches_commons/caches_data/position.cache.php"],
        "version":{
            "type":"file",
            "file":"caches/configs/version.php",
            "regular":"'pc_version' => 'V(\\d+.\\d+.\\d+)'",
            "vul_version":["9.6.3"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"phpcms9.6.3 has multiple back-end high-risk vulnerabilities CNVD-2017-07975, CNVD-2017-10421, CNVD-2017-26605, CNVD-2017-26126, CNVD-2017-34121, CNVD-2019-30562, CNVD-2020-13578\nVulnerability reference:http://cn-sec.com/archives/475799.html The official party has not yet provided a fixhttps://www.phpcmsv9.cn/index.html#, it is recommended to set a strong password for back-end login"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"likeshop",
        "ps":"likeshop2.5.7 front-end file upload vulnerability",
        "name":"likeshop2.5.7 front-end file upload vulnerability",
        "determine":["application/admin/controller/DistributionMember.php","config/project.php"],
        "version":{
            "type":"file",
            "file":"config/project.php",
            "regular":"'project.version', '(\\d+.\\d+.\\d+).",
            "vul_version":["2.5.7"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"likeshop2.5.7 has front-end file upload vulnerability, refer to:https://zhuanlan.zhihu.com/p/598780174 \nIt is recommended to use the enterprise versionhttp://www.likeshop.cn/source_download?id=1&type=2 or set validation filtering for uploaded files or remove the execution permission of the upload directory in the back-end"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"iCMS",
        "ps":"iCMS7.0.16 back-end SQL injection vulnerability",
        "name":"iCMS7.0.16 back-end SQL injection vulnerability",
        "determine":["app/admincp/admincp.app.php","app/apps/admincp/apps.manage.php","core/iCMS.version.php"],
        "version":{
            "type":"file",
            "file":"core/iCMS.version.php",
            "regular":"'iCMS_VERSION', 'V(\\d+.\\d+.\\d+)'",
            "vul_version":["7.0.16"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"iCMS7.0.16 has back-end SQL injection, refer to:https://blog.csdn.net/yun2diao/article/details/91475625 \nRepair suggestion: Upgrade to version 8.0.0 or higher, or add filtering in the back-end database.admincp.php file where SQL is executed"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"WellCMS",
        "ps":"WellCMS2.0Beta2 back-end file upload vulnerability CNVD-2020-03881",
        "name":"WellCMS2.0Beta2 back-end file upload vulnerability CNVD-2020-03881",
        "determine":["admin/route/flag.php","lang/zh-cn/bbs_install.php","model/misc_url_format.func.php"],
        "version":{
            "type":"file",
            "file":"lang/zh-cn/bbs_install.php",
            "regular":"WellCMS X (\\d+.\\d+.\\d+) Installation Wizard",
            "vul_version":["2.0.0"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"route/attach.php",
                "regular":"1 == $mode ? $ext = 'jpeg' : (!in_array($ext, $filetypes['all'], TRUE) and $ext = '_' . $ext);"
            }]
        },
        "repair":"WellCMS2.0Beta2 has back-end file upload vulnerability, refer to:https://xz.aliyun.com/t/7284\nRepair suggestion: Upgrade to version 2.3.0 or higherhttp://www.wellcms.cn/read-281.html"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"chanzhieps",
        "ps":"Chanzhi Enterprise Portal System 7.0.1 back-end command execution vulnerability CNVD-2018-12325",
        "name":"Chanzhi Enterprise Portal System 7.0.1 back-end command execution vulnerability CNVD-2018-12325",
        "determine":["www/system/framework/parser.raintpl.class.php","www/system/config/chanzhieps.php","www/system/module/action/control.php"],
        "version":{
            "type":"file",
            "file":"www/system/config/chanzhieps.php",
            "regular":"config->version    = '(\\d+.\\d+)'",
            "vul_version":["7.0"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"www/system/module/ui/model.php",
                "regular":"'<\\?php'"
            }]
        },
        "repair":"Chanzhi Enterprise Portal System 7.0.1 has back-end command execution vulnerability CNVD-2018-12325 refer to:https://blog.csdn.net/xxx9686/article/details/127058770 \nRepair suggestion: Upgrade to version 8.2 or higherhttps://www.zsite.com/download/chanzhi8.2-379.html"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"PHPOK",
        "ps":"PHPOK6.0 has multiple file upload vulnerabilities CNVD-2021-39276, CNVD-2021-39278",
        "name":"PHPOK6.0 has multiple file upload vulnerabilities CNVD-2021-39276, CNVD-2021-39278",
        "determine":["extension/mobiledetect/mobiledetectlib/Mobile_Detect.php","_app/dirtywords/admin.control.php","plugins/identifier/admin.php"],
        "version":{
            "type":"file",
            "file":"version.php",
            "regular":"define\\(\"VERSION\",\"(\\d+.\\d+)\"\\)",
            "vul_version":["6.0"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"PHPOK6.0 has multiple file upload vulnerabilities CNVD-2021-39276, CNVD-2021-39278, CNVD-2021-46925, CNVD-2021-51872, CNVD-2021-51871\nRepair suggestion: Upgrade to version 6.4 or higherhttps://www.phpok.com/download-center.html"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"PHPOK",
        "ps":"PHPOK5.4 has deserialization vulnerability",
        "name":"PHPOK5.4 has deserialization vulnerability",
        "determine":["extension/mobile/Mobile_Detect.php","_app/dirtywords/admin.control.php","plugins/identifier/admin.php"],
        "version":{
            "type":"file",
            "file":"version.php",
            "regular":"define\\(\"VERSION\",\"(\\d+.\\d+)\"\\)",
            "vul_version":["5.4"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"PHPOK5.4 has deserialization vulnerability, refer to:https://github.com/qinggan/phpok/issues/8\nRepair suggestion: Upgrade to version 6.4 or higherhttps://www.phpok.com/download-center.html"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"PHPOK",
        "ps":"PHPOK6.0~6.4.003 front-end SQL injection vulnerability",
        "name":"PHPOK6.0~6.4.003 front-end SQL injection vulnerability",
        "determine":["extension/mobiledetect/mobiledetectlib/Mobile_Detect.php","_app/dirtywords/admin.control.php","plugins/identifier/admin.php"],
        "version":{
            "type":"file",
            "file":"version.php",
            "regular":"define\\(\"VERSION\",\"(.*)\"",
            "vul_version":["6.0","6.1","6.2","6.3","6.4.003"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"PHPOK6.0~6.4.003 has SQL injection vulnerability, refer to:https://github.com/qinggan/phpok/issues/15\nRepair suggestion: Upgrade to the latest versionhttps://www.phpok.com/download-center.html"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"DouPHP",
        "ps":"DouPHP1.5 20190711 back-end code execution vulnerability",
        "name":"DouPHP1.5 20190711 back-end code execution vulnerability",
        "determine":["include/search.inc.php","install/data/backup/douphp.sql","admin/include/cloud.class.php"],
        "version":{
            "type":"file",
            "file":"install/data/backup/douphp.sql",
            "regular":"VERSION : v1.5 Beta2 (\\d*)",
            "vul_version":["20190711"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Refer to:https://blog.csdn.net/weixin_42633229/article/details/116605682 \nUse version 1.7 or higherhttps://www.douphp.com/history"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"OpenSNS",
        "ps":"OpenSNS6.1.0~6.2.0 front-end code execution vulnerability",
        "name":"OpenSNS6.1.0~6.2.0 front-end code execution vulnerability",
        "determine":["Application/Weibo/Controller/WeiboController.class.php","Application/Weibo/Widget/ShareWidget.class.php","Application/Common/Model/ScheduleModel.class.php"],
        "version":{
            "type":"file",
            "file":"Data/version.ini",
            "regular":"(\\d+.\\d+.\\d+)",
            "vul_version":["6.1.0"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Refer to:https://xz.aliyun.com/t/10013#toc-2 \nContact the developer to assist in fixing the vulnerabilityhttps://www.opensns.cn/index.php"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"74CMS",
        "ps":"Knight CMS v4.2.1~v4.2.129 back-end getshell vulnerability",
        "name":"Knight CMS v4.2.1~v4.2.129 back-end getshell vulnerability",
        "determine":["Application/Admin/Conf/config.php","Application/Admin/Controller/JobsController.class.php","ThinkPHP/Library/Behavior/BuildLiteBehavior.class.php"],
        "version":{
            "type":"file",
            "file":"install/Data/install_version.php",
            "regular":"4.2.(\\d+)'",
            "vul_version":"1~111",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Refer to:https://www.yuque.com/pmiaowu/bfgkkh/wecilm \nIt is recommended to use the latest version of Knight CMS SEhttps://www.74cms.com/download.html"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"74CMS",
        "ps":"Knight CMS v6.0.4~v6.0.47 file inclusion getshell vulnerability",
        "name":"Knight CMS v6.0.4~v6.0.47 file inclusion getshell vulnerability",
        "determine":["Application/Admin/Conf/config.php","Application/Admin/Controller/JobsController.class.php","ThinkPHP/Library/Behavior/BuildLiteBehavior.class.php"],
        "version":{
            "type":"file",
            "file":"install/Data/install_version.php",
            "regular":"'6.0.(\\d+)'",
            "vul_version":"4~47",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"file",
            "file":[{
                "file":"Application/Common/Controller/BaseController.class.php",
                "regular":"$view = new \\Think\\View;"
            },{
                "file":"ThinkPHP/Library/Think/View.class.php",
                "regular":"if(!is_file($templateFile)) E(L('_TEMPLATE_NOT_EXIST_'));"
            }]
        },
        "repair":"Refer to:https://xz.aliyun.com/t/8520#toc-2 \nRepair plan refer to:https://xz.aliyun.com/t/8520#toc-4\nAndhttps://www.74cms.com/news/show-2497.html\nOr use the latest version of Knight CMS SEhttps://www.74cms.com/download.html"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"cmseasy",
        "ps":"cmseasy7.7.5 back-end RCE vulnerability",
        "name":"cmseasy7.7.5 back-end RCE vulnerability",
        "determine":["config/union.php","template_admin/admin/menu/list.php","template_admin/admin/table/xfconsumption/list.php"],
        "version":{
            "type":"file",
            "file":"lib/inc/version.php",
            "regular":"'_VERNUM','(\\d+.\\d+.\\d+).",
            "vul_version":["7.7.5"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Update cmseasy to version 7.7.7 or higherhttps://www.cmseasy.cn/download/"
    },
    {
        "cms_list":[],
        "dangerous":"1",
        "cms_name":"qiboCMS",
        "ps":"QIBOcms7.0 back-end getshell vulnerability",
        "name":"QIBOcms7.0 back-end getshell vulnerability",
        "determine":["admin/ewebeditor/ewebeditor.php","member/style/blue.php","vote/data/config.php"],
        "version":{
            "type":"file",
            "file":"inc/common.inc.php",
            "regular":"qibosoft_Edition=\"V(\\d+.\\d+)\"",
            "vul_version":["7.0"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Refer to:https://xz.aliyun.com/t/2248\nUpdate QIBO CMS to the latest versionhttps://x1.php168.com/index/"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"XYHCMS",
        "ps":"xyhcms3.6.1012 back-end code execution vulnerability",
        "name":"xyhcms3.6.1012 back-end code execution vulnerability",
        "determine":["App/Common/Common/other.php","App/Mobile/Controller/EmptyController.class.php","Include/Conf/convention.php"],
        "version":{
            "type":"file",
            "file":"Data/resource/ver.php",
            "regular":"'XYHCMS_TIME' => '(\\d+)'",
            "vul_version":["20191012"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Refer to:https://xz.aliyun.com/t/7756#toc-0\nUpdate Xingyunhai CMS to the latest versionhttp://www.xyhcms.com/xyhcms"
    },
    {
        "cms_list":[],
        "dangerous":"1",
        "cms_name":"phpwind",
        "ps":"phpwind9.0.1~9.0.2 back-end code execution vulnerability",
        "name":"phpwind9.0.1~9.0.2 back-end code execution vulnerability",
        "determine":["src/applications/admin/conf/openplatformurl.php","windid/index.php","conf/windid/components.php"],
        "version":{
            "type":"file",
            "file":"src/wekit.php",
            "regular":"'NEXT_VERSION', '(\\d+.\\d+.\\d+)'",
            "vul_version":["9.0.1","9.0.2"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Refer to:https://xz.aliyun.com/t/3887\nIt is recommended to use the latest versionhttps://www.phpwind.vip/"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"Piwigo",
        "ps":"Piwigo12.2.0 front-end SQL injection vulnerability",
        "name":"Piwigo12.2.0 front-end SQL injection vulnerability",
        "determine":["include/ws_functions/pwg.users.php","tools/language/translation_validated.inc.php","admin/include/functions_metadata.php"],
        "version":{
            "type":"file",
            "file":"include/constants.php",
            "regular":"'PHPWG_VERSION', '(\\d+.\\d+.\\d+)'",
            "vul_version":["12.2.0"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Refer to:https://forum.butian.net/share/2030\nIt is recommended to update to the latest versionhttps://cn.piwigo.org/"
    },
    {
        "cms_list":[],
        "dangerous":"2",
        "cms_name":"Piwigo",
        "ps":"prestashop1.7.4.3 back-end code execution vulnerability",
        "name":"prestashop1.7.4.3 back-end code execution vulnerability",
        "determine":["tools/htmlpurifier/standalone/HTMLPurifier/Filter/index.php","app/config/set_parameters.php","controllers/admin/AdminFeaturesController.php"],
        "version":{
            "type":"file",
            "file":"config/autoload.php",
            "regular":"'_PS_VERSION_', '1.7.(\\d+.\\d+)'",
            "vul_version":"4.0~4.3",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Vulnerability fix refer to:https://github.com/PrestaShop/PrestaShop/pull/11287/commits\nIt is recommended to update to the latest versionhttps://github.com/PrestaShop/PrestaShop/releases"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"zzzcms",
        "ps":"zzzcmsV1.7.5~1.8.1 front-end RCE vulnerability",
        "name":"zzzcmsV1.7.5~1.8.1 front-end RCE vulnerability",
        "determine":["config/zzz_config.php","inc/zzz_main.php","inc/zzz_template.php"],
        "version":{
            "type":"file",
            "file":"inc/zzz_version.php",
            "regular":"ZZZ_VERSION = \"V(\\d+.\\d+.\\d+)\"",
            "vul_version":["1.8.1","1.7.5","1.8.0"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Refer to:https://blog.csdn.net/qq_40989258/article/details/112506404\nIt is recommended to update to version 2.2 or higher or the latest versionhttp://www.zzzcms.com/index.html"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"ourphpcms",
        "ps":"ourphpcms3.9.0 has multiple vulnerabilities",
        "name":"ourphpcms3.9.0 has multiple vulnerabilities",
        "determine":["client/manage/ourphp_productedit.php","client/user/ourphp_user.class.php","function/api/telcode/user_regcode.class.php"],
        "version":{
            "type":"file",
            "file":"config/ourphp_version.php",
            "regular":"ourphp_version=\"v(\\d+.\\d+.\\d+)\"",
            "vul_version":["3.9.0"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Refer to:https://xz.aliyun.com/t/12566#toc-6\nIt is recommended to update to the latest versionhttps://www.ourphp.net/club/forum.php?mod=viewthread&tid=1"
    },
    {
        "cms_list":["maccms10"],
        "dangerous":"3",
        "cms_name":"Thinkphp",
        "ps":"thinkphp5.X information leakage vulnerability",
        "name":"thinkphp5.X information leakage vulnerability",
        "determine":["thinkphp/base.php","thinkphp/library/think/App.php","thinkphp/library/think/Request.php"],
        "version":{
            "type":"file",
            "file":"thinkphp/base.php",
            "regular":"THINK_VERSION.+(\\d+.\\d+.\\d+)",
            "vul_version":"5.0.0~5.0.24",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"is_file",
            "file":[{
                "file":"runtime/log/{{now|yy_mm}}/{{now|dd}}.log"
            },{
                "file":"runtime/logs/{{now|yy_mm}}/{{now|dd}}.log"
            },{
                "file":"runtime/log/{{now-1|yy_mm}}/{{now-1|dd}}.log"
            },{
                "file":"runtime/logs/{{now-1|yy_mm}}/{{now-1|dd}}.log"
            },{
                "file":"runtime/log/{{now-2|yy_mm}}/{{now-2|dd}}.log"
            },{
                "file":"runtime/log/{{now-3|yy_mm}}/{{now-3|dd}}.log"
            },{
                "file":"runtime/log/{{now-4|yy_mm}}/{{now-4|dd}}.log"
            },{
                "file":"runtime/log/{{now-5|yy_mm}}/{{now-5|dd}}.log"
            }]
        },
        "repair":"Fix the vulnerability: Delete the log files under the runtime/log/ directory and turn off debug\nVulnerability reference:https://blog.csdn.net/weixin_40412037/article/details/113885372"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"pbootcms",
        "ps":"pbootcms 3.1.0~3.1.6 has a high-risk front-end code execution vulnerability",
        "name":"pbootcms 3.1.0~3.1.6 has a high-risk front-end code execution vulnerability",
        "determine":["apps/common/version.php","core/basic/Config.php","apps/admin/view/default/js/mylayui.js","apps/api/controller/ContentController.php"],
        "version":{
            "type":"file",
            "file":"apps/common/version.php",
            "regular":"app_version.+'(\\d+.\\d+.\\d+)'",
            "regular_len":0,
            "vul_version":"3.1.0~3.1.6",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Repair suggestion:https://www.pbootcms.com/changelog/ \nUpgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"YzmCMS",
        "ps":"YzmCMS 6.6~7.0 has a high-risk front-end code execution vulnerability",
        "name":"YzmCMS 6.6~7.0 has a high-risk front-end code execution vulnerability",
        "determine":["yzmphp/yzmphp.php","yzmphp/core/class/yzm_tag.class.php","common/data/version.php"],
        "version":{
            "type":"file",
            "file":"common/data/version.php",
            "regular":"'V(\\d+.\\d+)'",
            "regular_len":0,
            "vul_version":"6.6~7.0",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"version",
            "file":[]
        },
        "repair":"Repair suggestion:https://www.yzmcms.com/rizhi/ \nUpgrade to the latest version"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"Thinkphp3.1",
        "ps":"ThinkPHP3.1 information leakage vulnerability",
        "name":"ThinkPHP3.1 information leakage vulnerability",
        "determine":["Common/functions.php","Common/common.php","Common/runtime.php","Conf/debug.php","Lib/Core/Model.class.php","Lib/Core/ThinkException.class.php"],
        "version":{
            "type":"file",
            "file":"Common/runtime.php",
            "regular":"THINK_VERSION.+(\\d+.\\d+)",
            "vul_version":["3.1"],
            "ver_type":"list"
        },
        "repair_file":{
            "type":"is_file",
            "file":[{
                "file":"Runtime/Logs/Home/{{now|yy_mm_dd}}.log"
            },{
                "file":"Runtime/Logs/Home/{{now-1|yy_mm_dd}}.log"
            },{
                "file":"Runtime/Logs/Home/{{now-2|yy_mm_dd}}.log"
            },{
                "file":"Runtime/Logs/Home/{{now-3|yy_mm_dd}}.log"
            },{
                "file":"Runtime/Logs/Home/{{now-4|yy_mm_dd}}.log"
            },{
                "file":"Runtime/Logs/Home/{{now-5|yy_mm_dd}}.log"
            },{
                "file":"Runtime/Logs/Home/{{now-6|yy_mm_dd}}.log"
            }]
        },
        "repair":"Repair suggestion: Delete the log files under the Runtime/Logs/ directory and turn off debug\nVulnerability reference:https://blog.csdn.net/weixin_40412037/article/details/113885372"
    },
    {
        "cms_list":[],
        "dangerous":"3",
        "cms_name":"Thinkphp3.2",
        "ps":"ThinkPHP3.2 information leakage vulnerability",
        "name":"ThinkPHP3.2 information leakage vulnerability",
        "determine":["ThinkPHP/ThinkPHP.php","ThinkPHP/Common/functions.php","ThinkPHP/Conf/debug.php","ThinkPHP/Mode/api.php","ThinkPHP/Lang/zh-cn.php"],
        "version":{
            "type":"file",
            "file":"ThinkPHP/ThinkPHP.php",
            "regular":"THINK_VERSION.+(\\d+.\\d+.\\d+)",
            "vul_version":"3.2.0~3.2.6",
            "ver_type":"range"
        },
        "repair_file":{
            "type":"is_file",
            "file":[{
                "file":"Application/Runtime/Logs/Home/{{now|yy_mm_dd}}.log"
            },{
                "file":"Application/Runtime/Logs/Home/{{now-1|yy_mm_dd}}.log"
            },{
                "file":"Application/Runtime/Logs/Home/{{now-2|yy_mm_dd}}.log"
            },{
                "file":"Application/Runtime/Logs/Home/{{now-3|yy_mm_dd}}.log"
            },{
                "file":"Application/Runtime/Logs/Home/{{now-4|yy_mm_dd}}.log"
            },{
                "file":"Application/Runtime/Logs/Home/{{now-5|yy_mm_dd}}.log"
            },{
                "file":"Application/Runtime/Logs/Home/{{now-6|yy_mm_dd}}.log"
            },{
                "file":"Application/Runtime/Logs/Home/{{now-7|yy_mm_dd}}.log"
            }]
        },
        "repair":"Repair suggestion: Delete the log files under the Application/Runtime/Logs/ directory and turn off debug\nVulnerability reference:https://blog.csdn.net/weixin_40412037/article/details/113885372"
    }
]
        return result

    def getCmsType(self, webinfo, cmsinfo):
        '''
        @name 确定CMS类型
        @author lkq<2022-3-30>
        @param webinfo   网站信息
        @param cmsinfo   CMS信息
        '''

        for i in cmsinfo['determine']:
            path = webinfo['path'] + '/' + i
            if not os.path.exists(path):
                return False

        # 获取cms 的版本
        if 'cms_name' in webinfo:
            if webinfo['cms_name'] != cmsinfo['cms_name']:
                if not cmsinfo['cms_name'] in cmsinfo['cms_list']: return False

        version = self.getCmsVersion(webinfo, cmsinfo)
        if not version: return False
        webinfo['version_info'] = version
        # 判断是否在漏洞版本中
        if not self.getVersionInfo(version, cmsinfo['version']): return False
        webinfo['cms_name'] = cmsinfo['cms_name']
        # 判断该网站是否修复了
        is_vufix = self.getCmsVersionVulFix(webinfo, cmsinfo)
        if not is_vufix: return False
        webinfo['is_vufix'] = True
        return True

    def getVersionInfo(self, version, versionlist):
        '''
        @name 判断当前版本在不在受影响的版本列表中
        @author lkq<2022-3-30>
        @param version 版本号
        @param versionlist 版本号列表
        '''

        def compare_versions(v1, v2):
            """
            @name 比较两个版本号。它将版本号拆分为整数列表，然后逐级比较每一部分。如果一个版本号比另一个短，则用零填充较短的版本号
            @logic 比较两个版本号，返回 -1, 0, 1 分别表示 v1 < v2, v1 == v2, v1 > v2
            @param v1 版本号1
            @param v2 版本号2
            """
            v1_parts = list(map(int, v1.split('.')))
            v2_parts = list(map(int, v2.split('.')))

            # 补齐较短的版本号列表
            while len(v1_parts) < len(v2_parts):
                v1_parts.append(0)
            while len(v2_parts) < len(v1_parts):
                v2_parts.append(0)

            for i in range(len(v1_parts)):
                if v1_parts[i] < v2_parts[i]:
                    return -1
                elif v1_parts[i] > v2_parts[i]:
                    return 1
            return 0

        if versionlist['ver_type'] == 'range':
            # 原对比逻辑
            # try:
            #     versionlist = versionlist['vul_version']
            #     start, end = versionlist.split('~')
            #     if version.split('.')[0] >= start.split('.')[0] and version.split('.')[0] <= end.split('.')[0]:
            #         start = ''.join(start.split('.'))
            #         end = ''.join(end.split('.'))
            #         version = ''.join(version.split('.'))
            #         # 字典序对比,误报率高
            #         if start <= version <= end:
            #             return True
            #     return False
            # except:
            #     return False
            try:
                versionlist = versionlist['vul_version']
                start, end = versionlist.split('~')
                # 拆分成多个部分进行逐级比较
                if compare_versions(start, version) <= 0 and compare_versions(version, end) <= 0:
                    return True
                return False
            except:
                return False
        elif versionlist['ver_type'] == 'list':
            if version in versionlist['vul_version']:
                return True
            return False

    def getCmsVersion(self, webinfo, cmsinfo):
        '''
        @name 获取CMS版本号
        @author lkq<2022-3-30>
        @param get
        '''
        version = cmsinfo["version"]
        if 'regular_len' in version:
            info = version['regular_len']
        else:
            info = 0
        if version['type'] == 'file':
            path = webinfo['path'] + '/' + version['file']
            if os.path.exists(path):
                path_info = public.ReadFile(path)
                if path_info and re.search(version['regular'], path_info):
                    if not 'cms_name' in webinfo:
                        webinfo['cms_name'] = cmsinfo['cms_name']
                    return re.findall(version['regular'], path_info)[info]
        elif version['type'] == 'single_file':
            return "1"
        elif version["type"] == 'is_file':
            path = webinfo['path'] + '/' + version['file']
            if os.path.exists(path):
                return "1"
        return False

    def getCmsVersionVulFix(self, webinfo, cmsinfo):
        '''
        @name 判断漏洞是否修复
        @author lkq<2022-3-30>
        @param get
        '''
        repair_file = cmsinfo['repair_file']
        if repair_file['type'] == 'file':
            for i in repair_file['file']:
                path = webinfo['path'] + '/' + i['file']
                if os.path.exists(path):
                    path_info = public.ReadFile(path)
                    if not i['regular'] in path_info:
                        return True
        elif repair_file['type'] == 'single_file':
            for i in repair_file['file']:
                path = webinfo['path'] + '/' + i['file']
                if os.path.exists(path):
                    path_info = public.ReadFile(path)
                    if i['regular'] in path_info:
                        return True
        elif repair_file['type'] == 'version':
            return True
        elif repair_file['type'] == 'is_file':
            for i in repair_file['file']:
                path = webinfo['path'] + '/' + i['file']
                if os.path.exists(path):
                    return True
        elif repair_file['type'] == 'phpshell':
            for i in repair_file['file']:
                try:
                    path = webinfo['path'] + '/' + i['file']
                    public.WriteFile(path, i['phptext'])
                    dir_name = os.path.dirname(path)
                    getname = os.path.basename(path)
                    data = public.ExecShell("cd %s && php %s" % (dir_name, getname))
                    if len(data) <= 0: return False
                    if i['result'] in data[0]:
                        os.remove(path)
                        return True
                    else:
                        os.remove(path)
                except:
                    continue
        return False

    # 获取网站的信息
    def getWebInfo(self, get):
        '''
        @name 获取网站的信息
        @author lkq<2022-3-30>
        @param get
        '''
        return public.M('sites').where('project_type=?', ('PHP')).select()

    # 开始扫描全部
    def startScan(self, get):
        '''
        @name 开始扫描
        @author lkq<2022-3-30>
        @param get
        '''
        send_cms_type = {}  # 记录CMS类型
        result22 = []
        pay = self.__check_auth()
        time_info = int(time.time())
        # 获取网站信息
        webInfo = self.getWebInfo(None)
        if type(webInfo) == str:
            cache.set("scaing_info", result22, 1600)
            cache.set("scaing_info_time", time_info, 1600)
            result = {"info": result22, "time": time_info, "is_pay": pay}
            return public.return_message(0,0,result)

        config = self.get_config()
        for web in webInfo:
            send_flag = False  # 标记网站是否已记录
            for cms in config:
                data = cms
                if 'cms_name' in web:
                    if web['cms_name'] != cms['cms_name']:
                        if not web['cms_name'] in cms['cms_list']: continue
                if self.getCmsType(web, data):
                    if not 'cms' in web:
                        web['cms'] = []
                        web['cms'].append(cms)
                    else:
                        web['cms'].append(cms)
                    if not send_flag:
                        send_flag = True
                        if cms['cms_name'] in send_cms_type:
                            send_cms_type[cms['cms_name']] += 1
                        else:
                            send_cms_type[cms['cms_name']] = 1
                else:
                    if not 'cms' in web:
                        web['cms'] = []

                        # 判断为Wordpress CMS
            if 'cms_name' in  web and web["cms_name"]  == 'Wordpress':
                infos=self.__wordpress_scan.scan(web['path'])
                if len(infos)>=1:
                    web['is_vufix'] = True
                    if not 'cms' in web:
                        web['cms'] = []
                    for i3 in infos:
                        #整理数据添加到cms中
                        #如果css 大于7.0 则为高危
                        if i3["css"]>7.0:
                            dangerous=3
                        else:
                            dangerous=2
                        web["cms"].append({
                        "cms_name": "WordPress",
                        "cms_list": [],
                        "dangerous": "dangerous",
                        "determine": [],
                        "name": "WordPress plugin " + i3["name"] + " has a " + i3["vlun_info"] + " vulnerability with CVE ID: " + i3["cve"],
                        "repair": "Upgrade the plugin in the WordPress backend or uninstall the plugin",
                        "repair_file": [],
                        "version": [],
                        "ps": "WordPress plugin " + i3["name"] + " has a " + i3["vlun_info"] + " vulnerability with CVE ID: " + i3["cve"]
                        })
            if not 'is_vufix' in web:
                web['is_vufix'] = False
        for i in webInfo:
            if i['is_vufix']:
                result22.append(i)
        cache.set("scaing_info", result22, 1600)
        cache.set("scaing_info_time", time_info, 1600)
        result = {"info": result22, "time": time_info, "is_pay": pay}
        loophole_num = sum([len(i['cms']) for i in result['info']])
        result['loophole_num'] = loophole_num
        result['site_num'] = len(self.getWebInfo(None))
        try:
            public.WriteFile("/www/server/panel/data/scanning.json", json.dumps(result))
        except:
            pass
        try:
            path = '{}/data/mod_log.json'.format(public.get_panel_path())
            data = json.loads(public.readFile(path))
            import datetime
            key = datetime.datetime.now().strftime("%Y-%m-%d")
            if key not in data:  # 没有当日的数据
                self.send_cms_type(send_cms_type)  # 提交到云端
            elif 'vuln_scan_cms_type' not in data[key]:  # 类型不在当日
                self.send_cms_type(send_cms_type)  # 提交到云端
        except:
            self.send_cms_type(send_cms_type)  # 提交到云端
        return public.return_message(0,0,result)

    def send_cms_type(self, send_dict):
        '''
        @name 发送cms类型
        '''
        for key, value in send_dict.items():
            public.set_module_logs('vuln_scan_cms_type', key, value)

    def list(self, get):
        '''
        @name 获取上一次扫描记录(获取历史记录) 网站安全扫描+网站漏洞扫描
        @return webinfo
        '''
        pay = self.__check_auth()
        try:
            # 获取网站安全扫描的结果
            web_scan_file = '/www/server/panel/data/safeCloud/web_scan_result.json'
            web_scaning_times = 0
            if os.path.exists(web_scan_file):
                try:
                    web_scan_result = json.loads(public.ReadFile(web_scan_file))
                    web_scaning_times = web_scan_result['risk_count']['middle'] + web_scan_result['risk_count']['high']
                except: pass
            # 一个小时最多扫描一次
            if os.path.exists("/www/server/panel/data/scanning.json"):
                result = json.loads(public.ReadFile("/www/server/panel/data/scanning.json"))
                #有数据的时候
                if result["time"]  < int(time.time())+3600:
                    result["is_pay"] = pay
                    result["web_scaning_times"] = web_scaning_times
                    return result
            else:
                #没有数据的时候执行一下扫描
                result = {"info": [], "time": 0, 'loophole_num': 0,'site_num': 0}
                result["is_pay"] = pay
                result["web_scaning_times"] = web_scaning_times
                return self.startScan(None)
        except:
            if os.path.exists("/www/server/panel/data/scanning.json"):
                os.remove("/www/server/panel/data/scanning.json")
            result = {"info": [], "time": 0, 'loophole_num': 0, 'site_num': 0}
            result["is_pay"] = pay
            result["web_scaning_times"] = web_scaning_times
        return result


    def startAweb(self, get):
        '''
        @name 刷新单个
        '''
        webinfo = public.M('sites').where('project_type=? and name=?', ('PHP', get.name)).count()
        if not webinfo: return public.return_message(-1, 0, " The current website does not exist")
        return self.startScan(None)

    # 扫描单个网站
    def startScanWeb(self, get):
        '''
        @name 扫描单个网站
        @author lkq<2022-3-30>
        @param get.webserver
        '''
        webinfo = public.M('sites').where('project_type=? and name=?', ('PHP', get.name)).count()
        if not webinfo: return public.return_message(-1, 0, " The current website does not exist")
        webinfo = public.M('sites').where('project_type=? and name=?', ('PHP', get.name)).select()
        config = self.get_config()
        for web in webinfo:
            for cms in config:
                data = cms
                if self.getCmsType(web, data):
                    if not 'cms' in web:
                        web['cms'] = []
                        web['cms'].append(cms)
                    else:
                        web['cms'].append(cms)
                    # break
                else:
                    if not 'cms' in web:
                        web['cms'] = []
            if not 'is_vufix' in web:
                web['is_vufix'] = False
        return public.return_message(0, 0, webinfo)

    def startPath(self, get):
        '''
        @name 扫描目录
        @author lkq<2022-3-30>
        @param get.path
        '''
        path = get.path.strip()
        if not os.path.exists(path): return public.return_message(-1,0, "Directory does not exist")
        config = self.get_config()
        webinfo = [{"path": path, "name": path}]
        for web in webinfo:
            for cms in config:
                data = cms
                if self.getCmsType(web, data):
                    if not 'cms' in web:
                        web['cms'] = []
                        web['cms'].append(cms)
                    else:
                        web['cms'].append(cms)
                    break
                else:
                    if not 'cms' in web:
                        web['cms'] = []
            if not 'is_vufix' in web:
                web['is_vufix'] = False
        return public.return_message(0, 0, webinfo)

    def get_vuln_info(self, get):
        """获取漏洞扫描信息
        @return: dict {
            'status': bool 获取状态
            'msg': str 提示信息
            'data': {
                'time': str 扫描时间 (格式：2024-08-07 09:26:52)
                'loophole_num': int 漏洞数量
                'site_num': int 站点数量
            }
        }
        """
        # 默认返回数据
        default_data = {
            'time': public.format_date(),  # 当前时间，格式化为字符串
            'loophole_num': 0,
            'site_num': 0
        }

        try:
            # 检查文件是否存在
            scan_file = '/www/server/panel/data/scanning.json'
            if not os.path.exists(scan_file):
                return public.return_message(0,0,{'status': True, 'msg': 'No scanned data', 'data': default_data})

            # 读取文件内容
            result = public.readFile(scan_file)
            if not result:
                return public.return_message(0,0,{'status': True, 'msg': 'No scanned data', 'data': default_data})

            # 解析JSON数据
            try:
                scan_data = json.loads(result)
            except:
                return public.return_message(-1,0,{'status': False, 'msg': 'Scan data format error', 'data': default_data})

            # 提取所需字段
            return_data = {
                'loophole_num': int(scan_data.get('loophole_num', 0)),
                'site_num': int(scan_data.get('site_num', 0))
            }

            # 处理时间
            try:
                timestamp = int(scan_data.get('time', 0))
                if timestamp > 0:
                    # 将时间戳转换为格式化字符串
                    return_data['time'] = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(timestamp))
                else:
                    return_data['time'] = public.format_date()
            except:
                return_data['time'] = public.format_date()

            # 验证数据有效性
            if return_data['loophole_num'] < 0:
                return_data['loophole_num'] = 0
            if return_data['site_num'] < 0:
                return_data['site_num'] = 0

            return public.return_message(0,0,{
                'status': True,
                'msg': 'Successfully obtained',
                'data': return_data
            })

        except Exception as e:
            # public.WriteLog('scanning', '获取漏洞扫描信息失败: {}'.format(str(e)))
            return public.return_message(-1,0,{
                'status': False,
                'msg': 'Acquisition failed: {}'.format(str(e)),
                'data': default_data
            })


# ============================================================================
# 处理云端时区
# ============================================================================
import re
from datetime import datetime, timedelta


def parse_time_placeholder(text):
    """解析文本中的时间占位符并返回替换后的字符串"""

    # 提取表达式和格式
    def replace_placeholder(match):
        expr, days_offset, format_str = match.groups()

        # 计算日期
        days = abs(int(days_offset)) if days_offset else 0
        date = datetime.now() - timedelta(days=days)
        # 转换格式
        format_map = {
            'yy_mm': '20%y%m',
            'yy_mm_dd': '%y_%m_%d',
            'dd': '%d'
        }

        if format_str in format_map:
            return date.strftime(format_map[format_str])
        else:
            return match.group(0)  # 如果格式不匹配，返回原始占位符

    # 修改正则表达式以匹配字符串中的占位符部分
    pattern = r'{{\s*(now(-\d+)?)\s*\|\s*([a-zA-Z_]+)\s*}}'
    return re.sub(pattern, replace_placeholder, text)


def process_config(config_data):
    """处理配置数据，只替换"file"键中的时间占位符"""
    # 如果是字符串，直接返回（除非是在"file"键下）
    for item in config_data:
        if item["repair_file"]["file"]:
            for file_item in item["repair_file"]["file"]:
                # 处理其中的"file"键
                if "file" in file_item and file_item["file"][-4:] == '.log':
                    file_item["file"] = parse_time_placeholder(file_item["file"])
    return config_data
