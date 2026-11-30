/*!
 * Vue.js v2.5.17
 * (c) 2014-2018 Evan You
 * Released under the MIT License.
 */
    function showTime(clock){
        var now = new Date();
        var year = now.getFullYear();
        var month = now.getMonth();
        var day = now.getDate();
        var hour = now.getHours();
        var minu = now.getMinutes();
        var secondss = now.getSeconds();
        month = month+1;
        month = (month < 10 ? "0" : "") + month;
        day = (day < 10 ? "0" : "") + day;
        hours = (hour < 10 ? "0" : "") + hour;
        minutes = (minu < 10 ? "0" : "") + minu;
        seconds = (secondss < 10 ? "0" : "") + secondss;
        var time = year + "-" + month + "-" + day + " " + hours + ":" + minutes + ":" + seconds;
        clock.innerHTML = time;
    
    }

        function myScan() {
            alert("点击确认后开始扫描，请耐心等待");

            //呈现loading效果

            document.getElementById('loading').innerHTML= '正在进行漏洞扫描，稍后刷新页面，请等待  <img src=../static/static/Spinner-5.gif>';
            setTimeout(function () {
                location.href = "/svr";
            }, 6000);
        }

    //退出登录：直接跳转后端 /logout/，由后端 302 重定向到登录页
    function SessionLogout() {
        try {
            // 直接跳转能确保立即生效并遵循后端的重定向
            window.location.href = '/logout/';
        } catch (e) {
            // 兜底：若发生异常，仍尝试刷新
            document.location.reload();
        }
    }

    function mySubmitIndex() {
        alert("正在进行巡检，稍后刷新页面...");
        //呈现loading效果

        document.getElementById('loading').innerHTML= '页面加载中，请稍等  <img src=../static/static/Spinner-5.gif>';
    }

    function mySubmitIndexlog() {
        alert("正在进行日志读取，稍后刷新页面...");
        //呈现loading效果

        document.getElementById('loading').innerHTML= '页面加载中，请稍等  <img src=../static/static/Spinner-5.gif>';
    }

    function testmailSubmitIndex() {
        //呈现loading效果
        document.getElementById('loading').innerHTML= '邮件发送中，请稍等  <img src=../static/static/Spinner-5.gif>';
    }

    function validatePasswordComplexity(password) {
        if (!password || password.length < 8) {
            return '登录密码长度低于8位，请重新输入！';
        }
        if (!/[A-Z]/.test(password)) {
            return '登录密码需包含至少一个大写字母(A-Z)，请重新输入！';
        }
        if (!/[a-z]/.test(password)) {
            return '登录密码需包含至少一个小写字母(a-z)，请重新输入！';
        }
        if (!/[0-9]/.test(password)) {
            return '登录密码需包含至少一个数字(0-9)，请重新输入！';
        }
        if (!/[!@#$%^&*()_+\-=\[\]{}|;':",.\/<>?]/.test(password)) {
            return '登录密码需包含至少一个特殊符号(!@#$%^&*()_+-=[]{}|;\':",./<>?)，请重新输入！';
        }
        return '';
    }

   //新增用户
    function addusers() {
        var username = $("#username").val();
        var password = $("#password").val();
        var uname = $("#uname").val();

        var errMsg = validatePasswordComplexity(password);
        if (errMsg) {
            alert(errMsg);
            return;
        }

        $.ajax({
            type:"post",
            url: "/users/add/",
            data:{
                "username": username,
                "password": password,
                "uname": uname
            },
            cache : true,
            async : true,
            success: function (data){
                alert(data);
                if (data == '保存成功'){
                    document.location.reload();
                }
            },
            error:function (XMLHttpRequest, textStatus, errorThrown){
                alert("操作失败了，请尝试重新保存或联系管理员！");
            }
        });
    }

    // 获取当前行的账号名，删除使用
    function currtd(row, filed) {
        var tableHeadId = "#filed";
        var labelname = document.getElementById('usid');
        labelname.innerHTML = getCurrentRowFiledValue(row, filed, tableHeadId);
    }

    //row，当前行的this对象.filed，需要获取的字段值.tableHeadId，table表头行row的ID值.
    function getCurrentRowFiledValue(row, filed, tableHeadId) {
        //获取table表头所有td
        var fileds = $(tableHeadId).children();
        //记录表头中所有的字段
        var tableHeadFileds = [];
        //  长度-1，是减去操作列.
        for (let i = 0; i < fileds.length - 1; i++) {
            tableHeadFileds.push(fileds[i].id)
        }
        //找到当前行，指定的字段值.
        for (let i = 0; i < tableHeadFileds.length; i++) {
            if (tableHeadFileds[i] == filed) {
                //返回当前行的指定字段值.
                return $(row).parent().parent().children()[i].innerHTML;
            }
        }
    }

    //row，当前行的this对象.filed，需要获取的字段值.tableHeadId，table表头行row的ID值. | toresource()使用
    function getCurrentRowFiledValue2(row, filed, tableHeadId) {
        //获取table表头所有td
        var fileds = $(tableHeadId).children();
        //记录表头中所有的字段
        var tableHeadFileds = [];
        for (let i = 0; i < fileds.length; i++) {
            tableHeadFileds.push(fileds[i].id)
        }
        //找到当前行，指定的字段值.
        for (let i = 0; i < tableHeadFileds.length; i++) {
            if (tableHeadFileds[i] == filed) {
                //返回当前行的指定字段值.
                return $(row).parent().parent().children()[i].innerHTML;
            }
        }
    }

    //删除账号
    function delusers() {
        var username= document.getElementById("usid").innerHTML;
        console.log(username)
        $.ajax({
            type:"post",
            url: "/users/delete/",
            data:{
                "username": username,
            },
            cache : true,
            async : true,
            success: function (data){
                alert(data);
                if (data == '账号删除成功'){
                    document.location.reload();
                }
            },
            error:function (XMLHttpRequest, textStatus, errorThrown){
                alert("操作失败了，请尝试重新提交或联系管理员！");
            }
        });

    }

    // 获取当前行的账号名,修改使用
    function currtdupdate(row, filed) {
        var tableHeadId = "#filed";
        var labelname = document.getElementById('ussid');
        labelname.innerHTML = getCurrentRowFiledValue(row, filed, tableHeadId);
    }

    function updateusers() {
        var username= document.getElementById("ussid").innerHTML;
        var oldpassword = $("#oldpassword").val();
        var newpassword = $("#newpassword").val();
        var uuname = $("#uuname").val();

        var errMsg = validatePasswordComplexity(newpassword);
        if (errMsg) {
            alert(errMsg);
            return;
        }

        $.ajax({
            type:"post",
            url: "/users/update/",
            data:{
                "type": "0",
                "username": username,
                "oldpassword": oldpassword,
                'newpassword': newpassword,
                "uuname": uuname
            },
            cache : true,
            async : true,
            success: function (data){
                alert(data);
                if (data == '账号信息修改成功'){
                    SessionLogout();
                    document.location.reload();
                }
            },
            error:function (XMLHttpRequest, textStatus, errorThrown){
                alert("操作失败了，请尝试重新提交或联系管理员！");
            }
        });
    }

    //获取当前用户名和账号
    function getname(){
        $.ajax({
            type:"get",
            url: "/sessioninfo/",
            cache : true,
            async : true,
            success: function (data){
                var sname = document.getElementById('usssid');
                var uname = document.getElementById('uuuname');
                var res = data.split(",");
                sname.innerHTML = res[0];
                uname.innerHTML = res[1];
            },
            error:function (XMLHttpRequest, textStatus, errorThrown){
                alert("操作失败了，请联系管理员！");
            }
        });
    }

    //修改用户密码
    function updateuserspasswd() {
        var username= document.getElementById("usssid").innerHTML;
        var uuname= document.getElementById("uuuname").innerHTML;
        var oldpassword = $("#oldpasswd").val();
        var newpassword = $("#newpasswd").val();

        var errMsg = validatePasswordComplexity(newpassword);
        if (errMsg) {
            alert(errMsg);
            return;
        }

        $.ajax({
            type:"post",
            url: "/users/update/",
            data:{
                "type": "1",
                "username": username,
                "oldpassword": oldpassword,
                'newpassword': newpassword,
                "uuname": uuname
            },
            cache : true,
            async : true,
            success: function (data){
                if (data == '账号信息修改成功'){
                    alert("密码修改成功，请重新登录");
                    SessionLogout();
                    document.location.reload();
                }else{
                    alert(data);
                }
            },
            error:function (XMLHttpRequest, textStatus, errorThrown){
                alert("操作失败了，请尝试重新保存或联系管理员！");
            }
        });
    }

    // 获取当前行的邮箱
    function currtdemail(row, filed) {
        var tableHeadId = "#filed";
        var value = getCurrentRowFiledValue(row, filed, tableHeadId);
        var delLabel = document.getElementById('delname');
        if (delLabel) {
            delLabel.innerHTML = value;
        }
        return value;
    }

    function currtdemailoff(row, filed) {
        var email = currtdemail(row, filed);
        updateAlarmEmailStatus(email, 'offalarmemail');
    }

    function currtdemailon(row, filed) {
        var email = currtdemail(row, filed);
        updateAlarmEmailStatus(email, 'onalarmemail');
    }

    function updateAlarmEmailStatus(email, actionType) {
        if (!email) {
            alert("未能获取邮箱地址，请刷新页面后重试！");
            return;
        }
        $.ajax({
            type:"post",
            url: "/alarmsetting/",
            data:{
                "alarmemail": email,
                "type": actionType
            },
            cache : true,
            async : true,
            success: function (data){
                alert(data);
                if (data == '保存成功'){
                    document.location.reload();
                }
            },
            error:function (){
                alert("操作失败了，请尝试重新保存或联系管理员！");
            }
        });
    }

    // 新增告警邮箱
    function addalarmemail() {
        var alarmemail = $("#alarmemail").val();
        if (!alarmemail || alarmemail.trim() === '') {
            alert("邮箱地址不能为空，请重新输入！");
            return;
        }
        alarmemail = alarmemail.trim();
        var mailPattern = /^\w+([\.-]?\w+)*@\w+([\.-]?\w+)*(\.\w{2,4})+$/;
        if (!mailPattern.test(alarmemail)) {
            alert("邮箱格式不正确，请重新输入！");
            return;
        }
        $.ajax({
            type:"post",
            url: "/alarmsetting/",
            data:{
                "alarmemail": alarmemail,
                "type": 'addalarmemail'
            },
            cache : true,
            async : true,
            success: function (data){
                alert(data);
                if (data == '保存成功'){
                    $("#exampleModal").modal('hide');
                    document.location.reload();
                }
            },
            error:function (){
                alert("操作失败了，请尝试重新保存或联系管理员！");
            }
        });
    }

    // 设置资源告警阈值
    function setAlarmThreshold() {
        var cpuVal = $("#cpu_load").val();
        var memVal = $("#mem_usage").val();
        var diskVal = $("#disk_usage").val();

        if (!cpuVal || !memVal || !diskVal) {
            alert("阈值不能为空");
            return;
        }

        $.ajax({
            type: "post",
            url: "/alarmsetting/",
            data: {
                "type": 'setthreshold',
                "cpu_load": cpuVal,
                "mem_usage": memVal,
                "disk_usage": diskVal
            },
            cache: true,
            async: true,
            success: function (data) {
                alert(data);
                if (data === '保存成功') {
                    document.location.reload();
                }
            },
            error: function () {
                alert("操作失败了，请尝试重新保存或联系管理员！");
            }
        });
    }

    //删除告警邮箱
    function delalarmemail() {
        var label = document.getElementById('delname');
        var labelValue = label.textContent;
        $.ajax({
            type:"post",
            url: "/alarmsetting/",
            data:{
                "alarmemail": labelValue,
                "type": 'delalarmemail'
            },
            cache : true,
            async : true,
            success: function (data){
                alert(data);
                if (data == '删除成功'){
                    document.location.reload();
                }
            },
            error:function (XMLHttpRequest, textStatus, errorThrown){
                alert("操作失败了，请尝试重新保存或联系管理员！");
            }
        });
    }

    // 获取当前行的邮箱,发送测试使用
    function sendtestemail(row, filed) {
        //呈现loading效果
        document.getElementById('loading').innerHTML= '邮件发送中，请稍等  <img src=../static/static/Spinner-5.gif>';
        var tableHeadId = "#filed";
        labelname = getCurrentRowFiledValue(row, filed, tableHeadId);
        $.ajax({
            type:"post",
            url: "/sendemail/",
            data:{
                "alarmemail": labelname,
                "type": 'testemail'
            },
            cache : true,
            async : true,
            success: function (data){
                alert(data)
                if (data == '发送成功'){
                    document.location.reload();
                }else{
                    //关闭loading效果
                    document.getElementById('loading').innerHTML = ''
                }
            },
            error:function (XMLHttpRequest, textStatus, errorThrown){
                alert("操作失败了，请尝试重新保存或联系管理员！");
            }
        });
    }

    // 获取当前行的设备名称,资源监控图使用
    function toresource(row, tname) {
        var tableHeadId = "#filed";
        labelname = getCurrentRowFiledValue2(row, tname, tableHeadId);

        // 带参数跳转资源监控页面
        jumptoresource(labelname);

    }

    // 跳转资源监控页面
    function jumptoresource(labelname){
        url = "/resource/?devname=" + labelname;
        window.location.href = url;
    }

    // 获取当前行的设备名称,漏洞详情使用
    function tosvr(row, tname) {
        var tableHeadId = "#filed";
        labelname = getCurrentRowFiledValue2(row, tname, tableHeadId);

        // 带参数跳转资源监控页面
        jumptosvr(labelname);

    }

    // 获取当前行的设备名称,漏洞详情使用
    function tosvrweb(row, url, name) {
        document.getElementById('loading').innerHTML= '报告查询中，请稍等  <img src=../static/static/Spinner-5.gif>';
        var tableHeadId = "#filed";
        labelname = getCurrentRowFiledValue2(row, name, tableHeadId);
        labelurl = getCurrentRowFiledValue2(row, url, tableHeadId);

        // 带参数跳转资源监控页面
        url = "/svr_webscan/?devname=" + labelname + '&devurl=' + labelurl;
        window.location.href = url;

    }

    // 跳转漏洞详情页面
    function jumptosvr(labelname){
        url = "/svr_gvm/?devname=" + labelname;
        window.location.href = url;
    }



    function checkformmail() {
        var mail_name = document.getElementById("mail_name").value;
        var mail_usr = document.getElementById("mail_usr").value;
        var mail_pw = document.getElementById("mail_pw").value;
        if (mail_name != '' && mail_usr != '' && mail_pw != ''){
            alert("已提交成功，可在告警设置中测试邮箱是否配置成功，稍后刷新页面...");   
            return true;    
        }else{
            alert("必填项不能为空！");
            return false; 
        }
    }

    function mySubmit_logs(logs_num) {
        var r = /^\+?[1-9][0-9]*$/;
        var inputValue = document.getElementById("logs_num").value;
        var isInteger = r.test(inputValue);
        if (!isInteger) {
            alert("数量必须填入数字整数类型！");
            location.reload();
        }else{
            alert("已提交成功，稍后刷新页面...");
        }
    }

    // 获取当前行的IP,开始扫描使用
    function startgvm(row, filed) {
        var tableHeadId = "#filed";
        labelname = getCurrentRowFiledValue(row, filed, tableHeadId);
        $.ajax({
            type:"post",
            url: "/scangvm/",
            data:{
                "hostip": labelname,
                "type": 'startscan'
            },
            cache : true,
            async : true,
            success: function (data){
                if (data == '0'){
                    alert('启动扫描成功，请稍后刷新扫描状态！')
                    document.location.reload();
                }else{
                    alert(data);
                }
            },
            error:function (XMLHttpRequest, textStatus, errorThrown){
                alert("操作失败了，请尝试重新保存或联系管理员！");
            }
        });
    }

    // 获取当前行的IP,开始扫描使用
    function startwebscan(row, url, name) {
        //呈现loading效果
        document.getElementById('loading').innerHTML= '任务启动中，请稍等  <img src=../static/static/Spinner-5.gif>';
        var tableHeadId = "#filed";
        labelurl = getCurrentRowFiledValue(row, url, tableHeadId);
        labelname = getCurrentRowFiledValue(row, name, tableHeadId);
        $.ajax({
            type:"post",
            url: "/scanwebscan/",
            data:{
                "labelurl": labelurl,
                "labelname": labelname,
                "type": 'startscan'
            },
            cache : true,
            async : true,
            success: function (data){
                if (data == '0'){
                    alert('启动扫描成功，请稍后刷新扫描状态！')
                    document.location.reload();
                }else{
                    //关闭loading效果
                    document.getElementById('loading').innerHTML = ''
                    alert(data);
                }
            },
            error:function (XMLHttpRequest, textStatus, errorThrown){
                alert("操作失败了，请尝试重新保存或联系管理员！");
            }
        });
    }

    // 获取当前行的url和json名称,开始扫描目录使用
    function startdir(row, dirurl, dirjson,dirstatus) {
        //呈现loading效果
        document.getElementById('loading').innerHTML= '任务执行中，请稍等  <img src=../static/static/Spinner-5.gif>';
        var tableHeadId = "#filed";
        labelurl = getCurrentRowFiledValue(row, dirurl, tableHeadId);
        labeljson = getCurrentRowFiledValue(row, dirjson, tableHeadId);
        labelstatus = getCurrentRowFiledValue(row, dirstatus, tableHeadId);
        document.getElementById('loading-overlay').style.display = 'flex';
        $.ajax({
            type:"post",
            url: "/dirsearch/",
            data:{
                "labelurl": labelurl,
                "labeljson": labeljson,
                "labelstatus": labelstatus,
                "type": 'startscan'
            },
            cache : true,
            async : true,
            success: function (data){
                if (data == '0'){
                    alert('启动扫描成功！')
                    document.location.reload();
                }else{
                    alert(data);
                    document.location.reload();
                }
            },
            error:function (XMLHttpRequest, textStatus, errorThrown){
                alert("操作失败了，请尝试重新保存或联系管理员！");
                document.getElementById('loading-overlay').style.display = 'flex';
            }
        });

    }

    // 目录详情使用
    function todir(row, dirurl, dirjson) {
        var tableHeadId = "#filed";
        dirjson = getCurrentRowFiledValue2(row, dirjson, tableHeadId);
        dirurl = getCurrentRowFiledValue2(row, dirurl, tableHeadId);

        // 带参数跳转资源监控页面
        jumptodir(dirjson,dirurl);

    }

    // 跳转漏洞详情页面
    function jumptodir(dirjson,dirurl){
        url = "/dirsearchresult/?dirjson=" + dirjson + "&dirurl=" + dirurl;
        window.location.href = url;
    }

    // 获取当前行的IP,删除漏洞扫描使用
    function deldir(row, dirurl, dirjson) {
        var tableHeadId = "#filed";
        labelurl = getCurrentRowFiledValue(row, dirurl, tableHeadId);
        labeljson = getCurrentRowFiledValue(row, dirjson, tableHeadId);
        var r=confirm("是否确认删除？");
        if (r==true){
        $.ajax({
            type:"post",
            url: "/dirsearch/",
            data:{
                "labelurl": labelurl,
                "labeljson": labeljson,
                "type": 'delscan'
            },
            cache : true,
            async : true,
            success: function (data){
                if (data == '0'){
                    alert('删除成功！')
                    document.location.reload();
                }else{
                    alert(data);
                    document.location.reload();
                }
            },
            error:function (XMLHttpRequest, textStatus, errorThrown){
                alert("操作失败了，请尝试重新操作或联系管理员！");
            }
        });
        }
        else
        {
            document.location.reload();
        }
    }

    // 刷新漏洞扫描任务状态
    function refreshgvm() {

        //呈现loading效果
        document.getElementById('loading').innerHTML= '刷新状态中，请稍等  <img src=../static/static/Spinner-5.gif>';

        $.ajax({
            type:"post",
            url: "/scangvm/",
            data:{
                "type": 'refreshscan'
            },
            cache : true,
            async : true,
            success: function (data){
                if (data == '0'){
                    alert('刷新状态成功！')
                    document.location.reload();
                }else{
                    alert('操作失败，请联系管理员处理');
                    document.location.reload();
                }
            },
            error:function (XMLHttpRequest, textStatus, errorThrown){
                alert("操作失败了，请尝试重新操作或联系管理员！");
                document.location.reload();
            }
        });
    }

    // 刷新WEB漏洞扫描任务状态
    function refreshwebscan() {

        //呈现loading效果
        document.getElementById('loading').innerHTML= '刷新状态中，请稍等  <img src=../static/static/Spinner-5.gif>';

        $.ajax({
            type:"post",
            url: "/scanwebscan/",
            data:{
                "type": 'refreshscan'
            },
            cache : true,
            async : true,
            success: function (data){
                if (data == '0'){
                    alert('刷新状态成功！')
                    document.location.reload();
                }else{
                    alert('操作失败，请联系管理员处理');
                    document.location.reload();
                }
            },
            error:function (XMLHttpRequest, textStatus, errorThrown){
                alert("操作失败了，请尝试重新操作或联系管理员！");
                document.location.reload();
            }
        });
    }

    // 获取当前行的IP,删除漏洞扫描使用
    function delgvm(row, ipaddr, hostname) {
        var tableHeadId = "#filed";
        ipaddrname = getCurrentRowFiledValue(row, ipaddr, tableHeadId);
        hostna = getCurrentRowFiledValue(row, hostname, tableHeadId);
        var r=confirm("是否确认删除？");
        if (r==true){
        $.ajax({
            type:"post",
            url: "/scangvm/",
            data:{
                "hostip": ipaddrname,
                "hostname": hostna,
                "type": 'delscan'
            },
            cache : true,
            async : true,
            success: function (data){
                if (data == '0'){
                    alert('删除扫描设备成功！')
                    document.location.reload();
                }else{
                    alert(data);
                }
            },
            error:function (XMLHttpRequest, textStatus, errorThrown){
                alert("操作失败了，请尝试重新操作或联系管理员！");
            }
        });
        }
        else
        {
            document.location.reload();
        }
    }

    // 获取当前行的IP,删除漏洞扫描使用
    function delwebscan(row, ipaddr, hostname) {
        var tableHeadId = "#filed";
        ipaddrname = getCurrentRowFiledValue(row, ipaddr, tableHeadId);
        hostna = getCurrentRowFiledValue(row, hostname, tableHeadId);
        var r=confirm("是否确认删除？");
        if (r==true){
        $.ajax({
            type:"post",
            url: "/scanwebscan/",
            data:{
                "hostip": ipaddrname,
                "hostname": hostna,
                "type": 'delscan'
            },
            cache : true,
            async : true,
            success: function (data){
                if (data == '0'){
                    alert('删除扫描设备成功！')
                    document.location.reload();
                }else{
                    alert(data);
                }
            },
            error:function (XMLHttpRequest, textStatus, errorThrown){
                alert("操作失败了，请尝试重新操作或联系管理员！");
            }
        });
        }
        else
        {
            document.location.reload();
        }
    }

    // 生成随机值
    function generateRandomFileName() {
        const characters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
        let fileName = '';
        for (let i = 0; i < 10; i++) {
            fileName += characters.charAt(Math.floor(Math.random() * characters.length));
        }
        return fileName;
    }

   //中间件漏洞扫描
    function middlewareselect() {
        var searchinput = $("#searchinput").val();
        if(searchinput === '' || searchinput === null){
            alert("域名不能为空，请重新输入！");
            return
        }
        document.getElementById('loading').innerHTML= '漏洞扫描中，请稍等  <img src=../static/static/Spinner-5.gif>';
        let ym = document.getElementById('ym')
        var element = document.getElementById('showk');
        document.getElementById('loading-overlay').style.display = 'flex';
        $.ajax({
            type:"post",
            url: '/middleware/',
            data:{
                "searchinput": searchinput
            },
            cache : true,
            async : true,
            success: function (data){
                ym.innerHTML= data.replace(/\n/g, "<br>")

                if (element) {
                    element.style.display = 'block'; // 或其他值
                } else {
                    console.log('element元素未找到');
                }
                document.getElementById('loading').innerHTML= '';
                document.getElementById('loading-overlay').style.display = 'none';
            },
            error:function (XMLHttpRequest, textStatus, errorThrown){
                document.getElementById('loading').innerHTML= '';
                alert("操作失败了，请尝试重新保存或联系管理员！");
            }
        });

    }


   //域名信息查询
    function domainselect() {
        var searchinput = $("#searchinput").val();
        if (searchinput === '' || searchinput === null) {
            alert("域名不能为空，请重新输入！");
            return;
        }

        document.getElementById('loading').innerHTML = '数据查询中，请稍等  <img src=../static/static/Spinner-5.gif>';
        let ym = document.getElementById('ym');
        let ip = document.getElementById('ip');
        let gj = document.getElementById('gj');
        let sf = document.getElementById('sf');
        let cs = document.getElementById('cs');
        let jd = document.getElementById('jd');
        let wd = document.getElementById('wd');
        let isp = document.getElementById('isp');
        let as = document.getElementById('as');
        var element = document.getElementById('showk');

        var urladd = "/api/domain/resolve?domain=" + encodeURIComponent(searchinput);
        $.ajax({
            type: "get",
            url: urladd,
            cache: true,
            async: true,
            success: function (data) {
                if (!data.success) {
                    alert(data.message || "解析失败");
                    document.getElementById('loading').innerHTML = '';
                    return;
                }
                var rs = data.data || {};
                ym.innerHTML = searchinput;
                ip.innerHTML = rs.query || '';
                gj.innerHTML = rs.country || '';
                sf.innerHTML = rs.regionName || '';
                cs.innerHTML = rs.city || '';
                jd.innerHTML = rs.lat || '';
                wd.innerHTML = rs.lon || '';
                isp.innerHTML = rs.isp || '';
                as.innerHTML = rs.as || '';
                if (element) {
                    element.style.display = 'block';
                } else {
                    console.log('element元素未找到');
                }
                document.getElementById('loading').innerHTML = '';
            },
            error: function (xhr) {
                document.getElementById('loading').innerHTML = '';
                var msg = "操作失败了，请尝试重新保存或联系管理员！";
                if (xhr.responseJSON && xhr.responseJSON.message) {
                    msg = xhr.responseJSON.message;
                }
                alert(msg);
            }
        });

    }


    // 获取当前行的IP,下载PDF报告使用
    function downloadpdf(row, ipaddr, hostname) {
        var tableHeadId = "#filed";
        ipaddrname = getCurrentRowFiledValue(row, ipaddr, tableHeadId);
        hostna = getCurrentRowFiledValue(row, hostname, tableHeadId);
        if (hostna != '完成'){
            alert("扫描未完成，没有PDF报告，请先完成扫描！")
        }else{
            var r=confirm("是否确认下载PDF报告文件？");
            if (r==true){
            $.ajax({
                type:"post",
                url: "/scangvm/",
                data:{
                    "hostip": ipaddrname,
                    "hostname": hostna,
                    "type": 'downloadscan'
                },
                cache : true,
                async : true,
                xhrFields: {responseType: 'blob'},
                success: function (data){
                    if (data == '1'){
                        alert("暂无报告，请确认扫描任务是否完成");
                    }else{
                        // 处理文件数据
                        var blob = new Blob([data], {type: 'application/pdf'});
                        // 创建URL
                        var url = window.URL.createObjectURL(blob);
                        // 创建A标签
                        var a = document.createElement('a');
                        a.href = url;
                        a.target = "_blank";
                        a.download = ipaddrname + "_report_" + generateRandomFileName()  + ".pdf";
                        // 模拟a点击
                        a.click();
                        // 释放URL对象
                        window.URL.revokeObjectURL(url);
                    }
                },
                error:function (XMLHttpRequest, textStatus, errorThrown){
                    alert("操作失败了，请尝试重新操作或联系管理员！");
                }
            });
            }
            else {
                document.location.reload();
            }
        }
    }

    // 获取当前行的IP,下载WEB扫描PDF报告使用
    function downloadwebpdf(row, url, name, status) {
        var tableHeadId = "#filed";
        labelurl = getCurrentRowFiledValue(row, url, tableHeadId);
        labelname = getCurrentRowFiledValue(row, name, tableHeadId);
        labelstatus = getCurrentRowFiledValue(row, status, tableHeadId);
        if (labelstatus != '完成'){
            alert("扫描未完成，没有PDF报告，请先完成扫描！")
        }else{
            var r=confirm("是否确认下载PDF报告文件？");
            if (r==true){
                document.getElementById('loading').innerHTML= '报告生成中，请稍等  <img src=../static/static/Spinner-5.gif>';
                $.ajax({
                    type:"post",
                    url: "/scanwebscan/",
                    data:{
                        "labelurl": labelurl,
                        "labelname": labelname,
                        "type": 'downloadscanpdf'
                    },
                    cache : true,
                    async : true,
                    xhrFields: {responseType: 'blob'},
                    success: function (data){
                        if (data == '1'){
                            alert("暂无报告，请确认扫描任务是否完成");
                            document.getElementById('loading').innerHTML= ''
                        }else{
                            // 处理文件数据
                            var blob = new Blob([data], {type: 'application/pdf'});
                            // 创建URL
                            var url = window.URL.createObjectURL(blob);
                            // 创建A标签
                            var a = document.createElement('a');
                            a.href = url;
                            a.target = "_blank";
                            a.download = labelname + "_report_" + generateRandomFileName()  + ".pdf";
                            // 模拟a点击
                            a.click();
                            // 释放URL对象
                            window.URL.revokeObjectURL(url);
                            document.getElementById('loading').innerHTML= ''
                        }
                    },
                    error:function (XMLHttpRequest, textStatus, errorThrown){
                        alert("操作失败了，请尝试重新操作或联系管理员！");
                        document.getElementById('loading').innerHTML= ''
                    }
                });
                // document.getElementById('loading').innerHTML= ''
            }
            else {
                document.location.reload();
            }
        }
    }

    // 获取当前行的IP,下载WEB扫描WORD报告使用
    function downloadwebword(row, url, name, status) {
        var tableHeadId = "#filed";
        labelurl = getCurrentRowFiledValue(row, url, tableHeadId);
        labelname = getCurrentRowFiledValue(row, name, tableHeadId);
        labelstatus = getCurrentRowFiledValue(row, status, tableHeadId);
        if (labelstatus != '完成'){
            alert("扫描未完成，没有Word报告，请先完成扫描！")
        }else{
            var r=confirm("是否确认下载Word报告文件？");
            if (r==true){
                document.getElementById('loading').innerHTML= '报告生成中，请稍等  <img src=../static/static/Spinner-5.gif>';
                $.ajax({
                    type:"post",
                    url: "/scanwebscan/",
                    data:{
                        "labelurl": labelurl,
                        "labelname": labelname,
                        "type": 'downloadscanword'
                    },
                    cache : true,
                    async : true,
                    xhrFields: {responseType: 'blob'},
                    success: function (data){
                        if (data == '1'){
                            alert("暂无报告，请确认扫描任务是否完成");
                            document.getElementById('loading').innerHTML= ''
                        }else{
                            // 处理文件数据
                            var blob = new Blob([data], {type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'});
                            // 创建URL
                            var url = window.URL.createObjectURL(blob);
                            // 创建A标签
                            var a = document.createElement('a');
                            a.href = url;
                            a.target = "_blank";
                            a.download = labelname + "_report_" + generateRandomFileName()  + ".docx";
                            // 模拟a点击
                            a.click();
                            // 释放URL对象
                            window.URL.revokeObjectURL(url);
                            document.getElementById('loading').innerHTML= ''
                        }
                    },
                    error:function (XMLHttpRequest, textStatus, errorThrown){
                        alert("操作失败了，请尝试重新操作或联系管理员！");
                        document.getElementById('loading').innerHTML= ''
                    }
                });
                // document.getElementById('loading').innerHTML= ''
            }
            else {
                document.location.reload();
            }
        }
    }