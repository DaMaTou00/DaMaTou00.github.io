---
title: "对象存储&Bucket桶"
date: 2026-12-09 23:25:00 +08:00
tags:
 - 对象存储
 - 云安全
 - Bucket
 - AK/SK
categories:
 - 云安全
---

# 对象存储&Bucket桶

## Bucket存储桶漏洞

### 不安全配置

#### 公共写

![image](/img/oss-bucket/image-20261209-2325-001.png)

文件内容

![image](/img/oss-bucket/image-20261209-2325-002.png)

![image](/img/oss-bucket/image-20261209-2325-003.png)

如果配置不当开启了公共读并且开启了存储桶的ListObject权限，那么访问存储桶uri即可直接获取到当前桶内的目录结构

![image](/img/oss-bucket/image-20261209-2325-004.png)

接着访问key即可下载对应文件

![image](/img/oss-bucket/image-20261209-2325-005.png)

#### 公共写

存储桶开启公共读写时候就会出现这个问题，可以用put上传文件并且如果上传文件名可控，可能造成文件覆盖。

![image](/img/oss-bucket/image-20261209-2325-006.png)

![image](/img/oss-bucket/image-20261209-2325-007.png)

![image](/img/oss-bucket/image-20261209-2325-008.png)

### 存储桶接管

管理员通过域名解析并绑定了一个存储桶，但是管理员将存储桶删除后，没有将域名解析的CNAME删除，这时会访问域名就会出现上面的情况，NoSuchBucket。

比如：

管理员配置了tmp-edu-h1.oss-cn-shanghai.aliyuncs.com这个域名指向xxx.xxx.com，那么访问xxx.xxx.com即可访问桶内资源。

但是在删除了当前存储桶时并没有删除解析的Cname记录，那么就会存在，直接访问xxx.xxx.com或tmp-edu-h1.oss-cn-shanghai.aliyuncs.com会出现如下情况。

![image](/img/oss-bucket/image-20261209-2325-009.png)

此时就可以接管该存储桶，自己创建一个名称为tmp-edu-h1的存储桶，地区与上述一致。

![image](/img/oss-bucket/image-20261209-2325-010.png)

此时就可以接管该存储桶，后续访问xxx.xxx.com即可访问到我们的文件。

![image](/img/oss-bucket/image-20261209-2325-011.png)

实战中如果说从Cname找到存储桶name会比较简单，但是逆推会比较麻烦。

比如：

访问如下域名，会自动跳转到对应云存储桶

![image](/img/oss-bucket/image-20261209-2325-012.png)

![image](/img/oss-bucket/image-20261209-2325-013.png)

此时就可以接管<BucketName>khhg1023</BucketName>这个

### Ak/Sk泄露

一般通过泄露的AK/SK就可以获取桶的所有权限

![image](/img/oss-bucket/image-20261209-2325-014.png)
