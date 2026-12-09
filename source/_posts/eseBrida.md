---
title: "eseBrida"
date: 2026-01-30 09:14:00
tags:
  - Android
  - 靶场
  - 反编译
categories:
  - 移动APP渗透
  - [移动APP渗透, 靶场练习]
---
# eseBrida

## 前期准备

反编译apk，修改其中写死的服务器ip地址

![image](/img/mobile-app/image-20260130011302-dl2fqvo.png)

反编译

`apktool d target.apk -o target_src`

**修改其中硬编码的ip字段**

`/output_folder/smali/com/ese/http/config/eseeServer.smali`

**修改http明文通信**

`AndroidManifest.xml` 里的 `<application>` 标签查看是否有 `android:networkSecurityConfig` 属性。如果有，根据路径找到它并修改；如果没有，添加 `android:usesCleartextTraffic="true"`。

打包

`java -jar apktool_2.12.1.jar b esebrida_src -o newone.apk`

生成签名

`keytool -genkey -v -keystore test.keystore -alias test -keyalg RSA -keysize 2048 -validity 10000`

签名

`jarsigner -keystore test.keystore new.apk test`

抓到包

![image](/img/mobile-app/image-20260130014118-fp7hfqx.png)

## 抓包

并未涉及抓包对抗，依旧vpn代理

## 加密算法分析

![image](/img/mobile-app/image-20260130014209-tf4xgw6.png)
