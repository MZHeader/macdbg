/* Benign loopback-only socket lifecycle, DNS routing and pin-decision probes. */
#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

__attribute__((noinline)) int fixture_pin_check(const char *host) {
    __asm__ volatile("" : : "r"(host) : "memory");
    return 0;
}
static int request(int fd, const char *expected) {
    const char data[] = "GET /check HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    if (send(fd, data, sizeof(data)-1, 0) != sizeof(data)-1) return 4;
    char response[2048]; size_t count=0; ssize_t n;
    while (count < sizeof(response)-1 && (n=read(fd,response+count,sizeof(response)-count-1))>0) count+=n;
    response[count]=0; close(fd); puts(response);
    return strstr(response,expected) ? 0 : 5;
}
static int dial(struct sockaddr_in address, unsigned short port, int extended) {
    address.sin_port=htons(port);
    int fd=socket(AF_INET,SOCK_STREAM,0);
    int result;
    if (extended) {
        sa_endpoints_t ep={.sae_dstaddr=(struct sockaddr *)&address,.sae_dstaddrlen=sizeof(address)};
        result=connectx(fd,&ep,SAE_ASSOCID_ANY,0,NULL,0,NULL,NULL);
    } else result=connect(fd,(struct sockaddr *)&address,sizeof(address));
    if(result) {perror("connect");close(fd);return -1;} return fd;
}
int main(int argc,char **argv) {
    if(argc<2)return 64;
    if(!strcmp(argv[1],"pin")) {
        int first=fixture_pin_check("connectivity.macdbg.invalid");
        int second=fixture_pin_check("other.invalid");
        int third=fixture_pin_check("connectivity.macdbg.invalid");
        printf("PIN:%d,%d,%d\n",first,second,third);
        return first==1 && second==0 && third==0 ? 0 : 10;
    }
    struct sockaddr_in address={.sin_len=sizeof(address),.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    if(!strcmp(argv[1],"ports") && argc==4) {
        struct addrinfo hints={.ai_family=AF_INET,.ai_socktype=SOCK_STREAM},*info=NULL;
        if(getaddrinfo("localhost",NULL,&hints,&info))return 6;
        memcpy(&address,info->ai_addr,sizeof(address));freeaddrinfo(info);
        int fd=dial(address,(unsigned short)atoi(argv[2]),0);
        if(fd<0 || request(fd,"fixture-online"))return 7;
        fd=dial(address,(unsigned short)atoi(argv[3]),1);
        return fd<0 ? 8 : request(fd,"native-online");
    }
    if(!strcmp(argv[1],"ip") && argc==3) {
        /* No DNS: model a custom resolver returning a known loopback IP. */
        int fd=dial(address,(unsigned short)atoi(argv[2]),1);
        return fd<0 ? 8 : request(fd,"fixture-online");
    }
    if(strcmp(argv[1],"aliases"))return 64;
    int listener=socket(AF_INET,SOCK_STREAM,0);
    if(bind(listener,(struct sockaddr *)&address,sizeof(address)) || listen(listener,1))return 1;
    socklen_t length=sizeof(address);getsockname(listener,(struct sockaddr *)&address,&length);
    int client=dial(address,ntohs(address.sin_port),0), accepted=accept(listener,NULL,NULL);
    if(client<0 || accepted<0)return 2;
    int alias=dup(client), second=dup(alias);if(dup2(client,second)!=second)return 3;
    const char first[]="POST /aliases HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\n\r\nab";
    write(client,first,sizeof(first)-1);close(client);
    write(alias,"cd",2);close(alias);write(second,"ef",2);shutdown(second,SHUT_WR);
    char buf[512];while(read(accepted,buf,sizeof(buf))>0){}
    write(accepted,"accepted-socket-marker",22);
    if(read(second,buf,sizeof(buf))<0)return 9;
    close(second);close(accepted);close(listener);puts("ALIASES:ok");return 0;
}
