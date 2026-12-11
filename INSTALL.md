# ManScan 安装流程（本地化部署方式）

## 环境准备

### Go语言交叉编译环境准备

#### 本地打包机器环境准备

MacOS先安装 FiloSottile/musl-cross/musl-cross:

`brew install FiloSottile/musl-cross/musl-cross`

如果要部署到 linux amd64 系统， cd 到 `server/cmd/server` 下，执行：

`CGO_ENABLED=1 GOOS=linux GOARCH=amd64 CC=x86_64-linux-musl-gcc CXX=x86_64-linux-musl-g++ go build -trimpath -o manscan`

如果要部署到 MacOS arm64 系统， cd 到 `server/cmd/server` 下，执行：

`CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 CC=clang CXX=clang++ go build -trimpath -o manscan`

扫描器 CLI 需要单独构建，cd 到 `cmd/nuclei` 下，按照上面的操作系统配置执行如下命令（以 要部署到 linux amd64 系统 为例）：

`CGO_ENABLED=1 GOOS=linux GOARCH=amd64 CC=x86_64-linux-musl-gcc CXX=x86_64-linux-musl-g++ go build -trimpath -o nuclei`


#### 部署机器环境准备

1、根据机器类型执行下面的命令，安装交叉编译环境

CentOS:
- mkdir -p /etc/yum.repos.d/
- wget https://copr.fedorainfracloud.org/coprs/ngompa/musl-libc/repo/epel-7/ngompa-musl-libc-epel-7.repo -O /etc/yum.repos.d/ngompa-musl-libc-epel-7.repo
- yum install -y musl-libc-static

Ubuntu:
- apt update
- apt install musl-tools

2、安装 nginx，用于部署前端项目

```bash
tee /etc/yum.repos.d/nginx.repo > /dev/null <<'EOF'
[nginx-stable]
name=nginx stable repo
baseurl=https://nginx.org/packages/centos/7/$basearch/
gpgcheck=1
gpgkey=https://nginx.org/keys/nginx_signing.key
enabled=1
EOF
    
yum install -y nginx
```

3、ManSacn 截图识别功能，为了防止部署的机器不兼容 ManScan 自带的缓存 chromium，可自行安装 chromium ，并在扫描任务发起的时候开启【使用系统 Chrome】

```bash
yum install -y chromium
# 安装中文字体，否则页面截图无法识别中文
yum install -y fontconfig wqy-microhei-fonts wqy-zenhei-fonts
```

4、上传特制的 libpcap 到 /work/manscan/ ，防止端口扫描的 【主机存活探测阶段】 不兼容（注意：创建完 manscan 服务后再执行这一步）

上传文件，可以先安装 rz sz 工具、解压工具：

```bash
yum install -y lrzsz
yum install -y unzip
```

- server/install/libpcap-musl-amd64-1.10.5.tar.gz
- server/install/libpcap-musl-amd64-1.10.5.tar.gz.sha256

执行安装命令：

```bash
cd /work/manscan &&
sha256sum -c libpcap-musl-amd64-1.10.5.tar.gz.sha256 &&
tar --no-same-owner -xzf libpcap-musl-amd64-1.10.5.tar.gz &&
chown -R root:root libpcap-musl &&
chmod -R go-w libpcap-musl &&
LD_LIBRARY_PATH=/work/manscan/libpcap-musl/lib \
  /lib/ld-musl-x86_64.so.1 --list \
  /work/manscan/libpcap-musl/lib/libpcap.so.1
```
确认没有缺库或缺符号错误后，配置服务加载私有库：

```bash
systemctl edit manscan.service
```
加入以下内容；若已有 LD_LIBRARY_PATH，保留原有必要目录：
```text
[Service]
Environment="LD_LIBRARY_PATH=/work/manscan/libpcap-musl/lib"
```
在允许中断运行任务的窗口重启：


```bash
systemctl daemon-reload
systemctl restart manscan.service
```


### 模版部署

将模版仓库上传位置 ： /root/manscan-templates 目录

注意 MacOS 系统不要带入 __MACOSX/ 文件夹

### manscan-fe 前端部署

1、构建前端静态文件

```bash
npm ci
npm run build
```

2、上传构建好的 dist 目录到 /work/manscan-fe


3、配置 Nginx

新建 `/etc/nginx/conf.d/manscan-fe.conf`

```text
server {
    listen 6080;
    server_name manscan-fe;

    root /work/manscan-fe;
    index index.html;

    # 前端静态资源
    location / {
        try_files $uri $uri/ /index.html;
    }

    # 后端接口代理
    location /api/ {
        proxy_pass http://127.0.0.1:8686;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```
4、重载 nginx

```bash
nginx -t
systemctl enable --now nginx
systemctl reload nginx
```

### 新建 ManScan 服务

1、创建 /work/manscan 目录，将打包好的二进制文件传到目录中 /work/manscan/manscan

2、将扫描器 CLI 上传到 `/work/manscan/bin/nuclei`

3、将配置文件 config.yaml 和 prompt.yaml 上传到 /work/manscan 目录

4、将 data 目录打包进 /work/manscan 目录

5、新建 manscan 日志目录

`mkdir -p /var/log/manscan`

6、系统服务创建

`vi /etc/systemd/system/manscan.service`

```
[Unit]
Description=Manscan Service

[Service]
User=root
WorkingDirectory=/work/manscan
ExecStart=/bin/bash -c 'exec /work/manscan/manscan >> /var/log/manscan/manscan.log 2>&1'
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

5、配置日志分片

创建 `/etc/logrotate.d/manscan`，写入：

```text
/var/log/manscan/manscan.log {
    daily
    maxsize 100M
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
```


6、服务启动

`systemctl start manscan`
