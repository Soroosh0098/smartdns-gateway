FROM scratch
COPY bin/smartdns-gateway-linux /smartdns-gateway
COPY third_party /licenses/third_party
COPY NOTICE.md /licenses/NOTICE.md
COPY LICENSE /licenses/LICENSE
ENTRYPOINT ["/smartdns-gateway"]
