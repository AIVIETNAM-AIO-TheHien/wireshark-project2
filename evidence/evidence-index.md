# Bằng chứng Wireshark Project 2

Các số frame DNS và traceroute dưới đây dùng hai capture cùng thư mục. Số frame SMTP dùng [bản sao nguyên vẹn của capture giảng viên phát](reference/smtp-2026.pcapng). Hai phiên đo chạy tuần tự trên Ubuntu 24.04 WSL2, interface eth0. Giữ nguyên các capture này khi trích dẫn và đối chiếu [SHA-256](SHA256SUMS.txt). Các ảnh trong [images](images/) chụp từ những capture này trong Wireshark. Khung đỏ đậm đánh dấu dòng gói, trường hoặc byte cần đọc. Tên ảnh bắt đầu bằng số thí nghiệm.

Các bảng do CLI xuất nằm ở [DNS](results/dns/dns_traffic_comparison.csv), [SMTP](results/smtp/smtp_dialogue.csv) và [traceroute](results/trace/trace_comparison.csv). Trong từng thư mục kết quả có thêm JSON và CSV chi tiết. Dùng bảng ở trang này khi cần số liệu theo dòng console hoặc theo phạm vi cả A lẫn AAAA.

## DNS

Log đầy đủ ở [dns-console.log](dns-console.log). Hai lệnh `tuoitre.vn` đầu tiên của BIND nslookup mặc định hỏi cả A và AAAA. Đối chiếu cùng query A cho bảng chính và ghi thêm tổng cả hai query cho toàn lệnh.

Khi trích log, ghép Step 2 `tuoitre.vn` với frame 1–4; Step 3 `set vc` với frame 9–28; Step 4 `set type=ns` đến tra `a.root-servers.net` với frame 29–32; lần đầu thấy `Truncated, retrying in TCP mode.` với frame 33–39; và `set debug` với frame 44–50. Log và capture xác nhận các phiên truy vấn này. Lần thu ban đầu chưa có bằng chứng xác nhận mã thoát của lệnh xóa cache.

| Exp. | Kết quả đo và số frame | Ảnh |
|---|---|---|
| 1 | UDP frame 1 → 2, client 49055 → server 53, chiều trả lời đảo port. Không có bắt tay. ID hai gói `0x9358`. Query flags `0x0100`, QD/AN/NS/AR là 1/0/0/0. QNAME `07 74 75 6f 69 74 72 65 02 76 6e 00`, QTYPE A (1), QCLASS IN (1). Reply flags `0x8180` tương ứng QR=1, Opcode=0, AA=0, TC=0, RD=1, RA=1, RCODE=0. Reply có 3 A/IN của tuoitre.vn, TTL 300 s, lần lượt 14.225.10.24, 123.30.151.125, 14.225.199.147. UDP lengths 36/84 B, RTT 54.569 ms. Frames 3/4 là query AAAA và phản hồi AN=0. | [Header](images/01-dns-udp-header.png), [reply](images/01-dns-response.png) |
| 2 | Stream 0 chứa A: SYN 9, SYN–ACK 10, ACK 11, query 12, ACK 13, response 14, ACK 15, FIN client 17, FIN server 19, ACK 21. Port 38263 → 53. Hai byte đầu payload TCP là `00 1c` (28) và `00 4c` (76), dùng để xác định biên message trên byte stream TCP. So với 1/2, cờ, question và tập A/TTL giống nhau, ID đổi thành `0x595e` và thứ tự A thay đổi. Stream 1 là lượt AAAA, query/reply 22/24. | [Stream A](images/02-dns-forced-tcp.png) |
| 3 | Bảng ngay bên dưới. Lệnh đều trả cùng tập ba IPv4, dù khác thứ tự hiển thị. TCP thêm bắt tay, ACK/FIN, TCP header/options và prefix 2 B trên mỗi DNS message. | [Frame và byte](images/03-dns-comparison.png) |
| 4 | Frame 29/30: NS/IN cho root `.`, QNAME `00`. Frame 31/32: A của a.root-servers.net → 198.41.0.4. Fallback: 33 UDP query (5.863823 s), 34 UDP reply (5.964942 s), 35 SYN (5.965320 s), 36 SYN–ACK (6.067199 s), 37 ACK (6.067260 s), 38 TCP query (6.067344 s), 39 TCP reply (6.172280 s). ID UDP `0x188a`, ID TCP `0xa977`, cùng A/IN và cùng server. Frame 34 có TC=1, AA=0, RD=1, RA=0, UDP len=500 B, 0/8/15 RR theo AN/NS/AR. Frame 39 có TC=0, AA=0, RD=1, RA=0, 520 B DNS và 0/8/16 RR. So với 107.520 ms lúc ép TCP, fallback mất 308.457 ms từ query tới answer, chênh 200.937 ms trong hai phép đo với hai server khác nhau. | [Tra địa chỉ root](images/04-dns-root-discovery.png), [Fallback](images/04-dns-fallback.png) |
| 5 | Lượt debug 44/45 → 46–50 lặp lại fallback. Frame 50 trả NOERROR với AN=0, NS=8, AR=16. nslookup in No answer vì không có A trực tiếp. Authority trỏ tới `vn.`; Additional có 8 A và 8 AAAA glue. Glue cung cấp IP để resolver tiếp tục tới các nameserver. Reply đầy đủ 520 B vượt 512 B của DNS UDP cổ điển; gói UDP DNS thực tế 492 B (500 trừ header UDP 8 B) và thiếu một RR AAAA so với TCP. Reply DNS của resolver ở frame 2 có 76 B. DNS thường qua UDP/TCP để lộ tên truy vấn trong capture. DoT dùng TLS thường trên TCP 853. DoH đặt DNS trong HTTPS trên cổng 443 mặc định. | [Referral](images/05-dns-referral.png), [RFC 7766](https://www.rfc-editor.org/rfc/rfc7766.html), [RFC 7858](https://www.rfc-editor.org/rfc/rfc7858.html), [RFC 8484](https://www.rfc-editor.org/rfc/rfc8484.html) |

Query gửi ID 16-bit để ghép reply cùng transaction, peer và câu hỏi. QR phân biệt query/reply, Opcode cho loại thao tác, AA đánh dấu trả lời có thẩm quyền, TC báo cắt ngắn, RD yêu cầu recursion, RA báo server hỗ trợ recursion và RCODE là trạng thái. Bốn count cho số entry trong Question/Answer/Authority/Additional. Cổng 53 là cổng dịch vụ; cổng tạm của client phân biệt các socket. TTL ghi thời gian RR còn có thể dùng trong cache. Với 8.8.8.8, RD=1 và RA=1 cho phép truy vấn recursive; root với RA=0 trả referral để resolver có thể tự tiếp tục iterative. Step 3 người dùng chọn TCP bằng `set vc`; Step 5 nslookup thấy TC và tự retry.

- **TN1** có thêm cây DNS của query frame 1, các bản ghi A và thời gian phản hồi ở frame 2. [Cây DNS của query](images/01-dns-expanded-query.png) · [Các bản ghi A và thời gian phản hồi](images/01-dns-expanded-answers.png)
- **TN2** đánh dấu hai byte `00 1c` ở frame 12 và `00 4c` ở frame 14. [Query](images/02-dns-prefix-query.png) · [Response](images/02-dns-prefix-response.png)
- **TN4** hiện `RD` và `UDP len` cùng `TC`, `AA`, `RA` và số bản ghi. [Chuỗi fallback](images/04-dns-fallback.png)
- **TN5** mở Authority và Additional của frame 50 để đối chiếu danh sách NS và glue với log `set debug`. [Cây DNS của referral](images/05-dns-referral-records.png)

| Phạm vi | UDP frame / bytes / IP+UDP / tới answer | TCP frame / bytes / IP+TCP / tới answer |
|---|---|---|
| Cùng question A | 2 / 188 B / 56 B / 54.569 ms | 10 / 784 B / 536 B / 107.520 ms |
| Toàn bộ A + AAAA | 4 / 393 B / 112 B / 111.712 ms | 20 / 1585 B / 1072 B / 206.249 ms |

Bytes lấy từ `frame.len`. Hai cột header tính độ dài IP và transport thực tế, không cộng Ethernet hay prefix DNS. Frame/bytes gồm phần đóng các TCP stream. Thời gian đo từ frame đầu đến frame chứa phản hồi cuối trong phạm vi hàng. Riêng A, TCP tốn thêm 8 frame, 596 B trên dây, 480 B header và 52.951 ms ở lượt đo này.

Đối chiếu kích thước TN5 theo cùng một đơn vị là byte của **thông điệp DNS**. Frame 2 có 76 B, frame 34 có 492 B và frame 39/50 có 520 B. Hai frame UDP lần lượt có `udp.length` là 84 B và 500 B, tính cả 8 B header UDP. Từ frame 34 sang 39, bản ghi `h.dns-servers.vn. AAAA` bổ sung 16 B địa chỉ và 12 B cho tên nén, loại, lớp, TTL và RDLENGTH. Tổng tăng 28 B, vượt giới hạn 512 B dùng trong lượt này. Bảng chi tiết nằm trong [dns_rrs.csv](results/dns/dns_rrs.csv).

## SMTP

| Exp. | Kết quả đo và số frame | Ảnh |
|---|---|---|
| 6 | TCP client 51319, server 25. SYN 1 là yêu cầu kết nối, SYN–ACK 2, ACK 3. MSS client 1460 B, MSS server 1363 B. Server gửi ứng dụng đầu tiên ở 4, reply 220, payload 49 B. SMTP cần luồng byte tin cậy và đúng thứ tự. | [Handshake và greeting](images/06-smtp-handshake.png) |
| 7 | Client ACK greeting ở 5 (ACK 50, Seq 1), vì SYN mỗi bên chiếm một đơn vị sequence space và greeting dài 49 B. HELO 6: 1+30=31, server ACK 7. Reply 250 ở 8: 50+35=85, client ACK 9. | [Seq và ACK](images/07-smtp-seq-ack.png) |
| 8 | `tcp.len > 0` cho 19 frame kể cả retransmission và DATA fragments. Envelope MAIL FROM ở 10, RCPT TO ở 14. Các địa chỉ trùng From/To ở IMF frame 34, nhưng MTA dùng envelope để định tuyến và người nhận xem header. DATA fragments 24, 26, 28, 30, 32. Frame 34 chứa `.\r\n` sau CRLF của dòng cuối và Wireshark hiện IMF tại 34. 2xx thành công, 3xx cần thêm dữ liệu, 4xx lỗi tạm thời, 5xx lỗi vĩnh viễn. Capture TCP 25 plaintext cho thấy envelope, header, body và reply. STARTTLS nâng cấp kết nối SMTP sang TLS nếu thương lượng thành công; submission thường dùng 587 với STARTTLS hoặc 465 với implicit TLS, có xác thực client. | [19 frame](images/08-smtp-dialogue.png), [Envelope/IMF](images/08-smtp-envelope-imf.png), [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321.html), [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314.html) |
| 9 | 15 retransmit 14, cùng Seq=73, Ack=99, Len=30. 17 duplicate ACK của 16, cùng Seq=99, Ack=103, Len=0. TSecr ở 16 là 997623249, chính là TSval của 14. TSecr ở 17 là 997623294, chính là TSval của 15. Capture có bằng chứng server nhận bản 14 và ACK lại sau bản lặp. Nguyên nhân chính xác khiến client retransmit chưa xác nhận được từ một điểm đo. Server gửi FIN trước ở 42 sau 221 ở 40; 43 ACK; 44 client FIN; 45 server ACK. | [Retransmission](images/09-smtp-retransmission.png), [Teardown](images/09-smtp-close.png) |

| Frame | Sự kiện SMTP |
|---|---|
| 4 | S → C 220 |
| 6 / 8 | C HELO / S 250 |
| 10 / 12 | C MAIL FROM / S 250 |
| 14 / 18 | C RCPT TO / S 250 |
| 20 / 22 | C DATA / S 354 |
| 24, 26, 28, 30, 32, 34 / 36 | C gửi message và dấu kết thúc / S 250 |
| 38 / 40 | C QUIT / S 221 |

Ảnh [envelope, IMF và dấu kết thúc](images/08-smtp-envelope-imf.png) đối chiếu `MAIL FROM` ở frame 10 và `RCPT TO` ở frame 14 với hai header được mở ở frame 34. Ba byte `2e 0d 0a` ở cuối frame 34 là dấu chấm và CRLF. CRLF của dòng trước nằm ở cuối phần dữ liệu liền trước.

## Traceroute

Hai log gốc là [UDP](trace-udp.log) và [ICMP](trace-icmp.log). Lệnh UDP `traceroute -n -p 53 8.8.8.8`. Lệnh ICMP `traceroute -n -I 8.8.8.8` chạy dưới root trong WSL. Ubuntu traceroute 2.1.5 gửi đồng thời nhiều probe, quan sát thêm cả các probe vượt hop đích trước khi chương trình nhận phản hồi.

Trên đúng phiên bản Linux 2.1.5, mục `-p port, --port=port` trong `man traceroute` ghi rằng với UDP, `-p` đặt cổng đích ban đầu và cổng tăng sau mỗi probe. Sáu probe đầu trong capture xác nhận cổng 53–58. Bộ lọc `dns` trả frame 1 và 17. Frame 1 là probe đi đến UDP port 53. Frame 17 là ICMP Time Exceeded có trích lại probe 1 bên trong payload, nên Wireshark cũng thấy lớp DNS ở phần được trích. Cả hai dòng cùng phản ánh một probe traceroute.

| Exp. | Kết quả đo và số frame | Ảnh |
|---|---|---|
| 10 | Nguồn 172.25.66.57, ba probe mỗi TTL. Sáu frame đầu ở bảng bên dưới. 16 probe đã gửi trước reply đầu frame 17; TTL của frame 16 là 6. Trên Linux, `-p 53` là port đích khởi đầu, sau đó tăng dần. Frame 1 bị dissector chọn DNS vì UDP dport 53, hiển thị unknown operation và malformed; payload là probe traceroute. | [Sáu probe](images/10-trace-first-probes.png), [DNS dissector](images/10-trace-dns-dissector.png) |
| 11 | Hop 1: frame 17, 172.25.64.1, ICMP 11/0, quote IP header và đầu UDP header có port 37334→53 khớp frame 1. RTT 0.848 ms so với 0.866 ms trên console. Hop 3: frame 44, 118.69.185.186, 11/0, quote 42709→59 khớp frame 7, RTT 13.413 ms so với 13.414 ms. UDP hop 11 `* * *`, probe dport 83/84/85, không có ICMP type 3/11 khớp trong capture. Hop 4 multipath: frame 10→29 từ 42.112.3.123, frame 11→27 và 12→43 từ 118.69.250.249. Port thay đổi có thể làm ECMP hash chọn đường khác; capture chỉ trực tiếp cho biết các router trả lời khác nhau. | [Ghép RTT](images/11-trace-match.png), [Multipath](images/11-trace-multipath.png), [Probe hop 11](images/11-trace-timeout-probes.png), [Filter reply rỗng](images/11-trace-timeout-replies.png) |
| 12 | Echo Request ICMP 8/0 (frame 118 trở đi), ID 522, sequence tăng và TTL thay đổi theo nhóm. Bộ probe TTL 12 là 169/171/175, nhận Echo Reply ICMP 0/0 từ 8.8.8.8 ở 188/195/196, tương ứng hop 12. Windows tracert dùng ICMP Echo; không có chế độ gửi probe UDP. | [TTL 12 và Echo Reply](images/12-trace-icmp-destination.png) |
| 13 | Bảng bên dưới. UDP chưa có phản hồi đích trong capture. Một UDP probe tới cổng đóng có thể nhận ICMP 3/3 Port Unreachable, còn UDP dport 53 trông như traffic tới dịch vụ DNS nhưng probe chứa dữ liệu traceroute. Frame 1 dừng ở hop 1 theo quote tại frame 17. Kết quả không xác nhận probe nào tới dịch vụ DNS. ICMP Echo tới được đích trong lượt này; đường đi và phản hồi phụ thuộc chính sách ACL, firewall và rate limiting từng giao thức. | [Phản hồi từ đích](images/13-trace-destination-replies.png) |

| UDP frame | TTL | Source port | Destination port | Payload |
|---|---:|---:|---:|---:|
| 1 | 1 | 37334 | 53 | 32 B |
| 2 | 1 | 35999 | 54 | 32 B |
| 3 | 1 | 54740 | 55 | 32 B |
| 4 | 2 | 46330 | 56 | 32 B |
| 5 | 2 | 46180 | 57 | 32 B |
| 6 | 2 | 35256 | 58 | 32 B |

- **TN10** hiện probe TTL 6 ở frame 16 ngay trước reply đầu tiên ở frame 17. Bộ lọc `dns` hiện cả probe gốc và phần trích trong ICMP. [Frame 1–17](images/10-trace-first-reply.png) · [Bộ lọc `dns`](images/10-trace-dns-dissector.png)
- **TN11** có frame 50–52 ở TTL 11. Bộ lọc ICMP type 3 hoặc 11 theo các cổng đích đã trích trả về 0 gói, khớp dòng `11  * * *` trong log UDP. [Bộ lọc TTL 11](images/11-trace-timeout-probes.png) · [Ảnh bộ lọc ICMP](images/11-trace-timeout-replies.png)
- **TN12** có sáu Echo Request đầu ở frame 118–123, TTL 1 rồi 2, ID 522 và sequence 1–6. Echo Reply từ đích khớp dòng hop 12 trong log ICMP. [Sáu Echo Request đầu](images/12-trace-icmp-probes.png) · [Phản hồi từ đích](images/12-trace-icmp-destination.png)

| Phép đo | UDP | ICMP |
|---|---:|---:|
| Số dòng hop console | 30 | 12 |
| Hop cuối có phản hồi trên console | 10 | 12 |
| Số dòng hoàn toàn `* * *` | 20 | 1 |
| Số probe thực tế trong capture | 90 | 46 |
| Kết thúc | Qua hop tối đa 30, không có reply đích | Echo Reply đầu khớp probe TTL 12, công cụ dừng ở hop 12 |

ICMP capture còn ghi một số probe đã gửi khi đang đợi phản hồi, đến TTL 16. Đếm tất cả 46 frame Echo Request trực tiếp, tránh đếm bản sao nằm trong ICMP error bằng cách kiểm tra protocol ngoài cùng.

Với đường đi đã đo tới `8.8.8.8`, chọn ICMP để xác nhận tới đích vì Echo Reply khớp probe TTL 12. Để kiểm tra dịch vụ DNS, dùng truy vấn DNS thật và xác nhận phản hồi của ứng dụng. Capture UDP chỉ cho thấy không có phản hồi kết thúc từ đích. Dữ liệu hiện có chưa xác định được thiết bị hoặc chính sách nào gây ra kết quả đó.
