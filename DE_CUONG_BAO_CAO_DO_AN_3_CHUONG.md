# ĐỀ CƯƠNG BÁO CÁO ĐỒ ÁN TỐT NGHIỆP

**Tên đề tài đã đăng ký:** Nghiên cứu và xây dựng hệ thống phát hiện xâm nhập dựa trên học máy nhằm phát hiện tấn công DDoS và SSH Brute Force

# MỞ ĐẦU

Internet giúp người dùng tiếp cận dịch vụ từ nhiều nơi và giúp người quản trị vận hành máy chủ từ xa. Khi các dịch vụ được mở qua mạng, máy chủ cũng phải tiếp nhận những truy cập có thể ảnh hưởng đến hoạt động hoặc an toàn của hệ thống. Chẳng hạn, tấn công từ chối dịch vụ phân tán có thể làm website phản hồi chậm hoặc gián đoạn. Trong khi đó, hành vi dò mật khẩu SSH hướng đến việc truy cập trái phép vào máy chủ. Hai trường hợp đặt ra một vấn đề chung là làm thế nào để nhận biết dấu hiệu đáng ngờ từ dữ liệu mà hệ thống giám sát thu được.

Từ vấn đề đó, nhóm chọn đề tài **“Nghiên cứu và xây dựng hệ thống phát hiện xâm nhập dựa trên học máy nhằm phát hiện tấn công DDoS và SSH Brute Force”**. Mục tiêu của đồ án là xây dựng một hệ thống IDS có thể thu thập lưu lượng, tổng hợp gói tin thành luồng mạng và đưa ra cảnh báo dựa trên kết quả phân loại. Đối tượng nghiên cứu gồm lưu lượng bình thường, lưu lượng liên quan đến hai dạng tấn công và các đặc trưng thống kê có thể dùng để phân biệt chúng.

Nhóm chọn học máy vì một đặc trưng riêng lẻ, chẳng hạn số gói hoặc thời lượng kết nối, thường chỉ phản ánh một phần hành vi đang diễn ra. Với dữ liệu đã gán nhãn, mô hình có thể học cách xem xét đồng thời nhiều đặc trưng. Nhóm sử dụng Random Forest và LightGBM để tìm hiểu hai cách phân loại trên cùng tập dữ liệu trong từng bài toán. Sau khi huấn luyện, nhóm tích hợp các mô hình vào IDS để quan sát cách chúng phản hồi với lưu lượng mà bộ thu tạo ra.

Đồ án sử dụng CIC-DDoS2019 cho nhánh DDoS. Nhánh SSH sử dụng các flow `BENIGN` và `SSH-Patator` từ CICIDS2017. Phần triển khai và thử nghiệm được thực hiện trong mạng nội bộ mô phỏng bằng máy ảo, nơi máy chủ cung cấp dịch vụ web và SSH. Hệ thống phân tích flow và cập nhật cảnh báo gần thời gian thực. Trong kịch bản SSH, nhật ký xác thực của máy chủ giúp đối chiếu các lần đăng nhập thất bại với kết quả mà mô hình đưa ra. Nhóm dùng tập kiểm tra có nhãn để đánh giá mô hình và dùng các lượt thử trong mạng máy ảo để kiểm tra hoạt động của hệ thống.

Đồ án gồm ba chương.

- **Chương 1. Tổng quan về tấn công DDoS, SSH Brute Force và hệ thống phát hiện xâm nhập.** Giới thiệu cơ chế, dấu hiệu và biện pháp phòng chống hai dạng tấn công, cùng kiến trúc và các phương pháp phát hiện của IDS. [Bản viết Chương 1](CHUONG_1_TONG_QUAN_DDOS_SSH_VA_IDS.md)
- **Chương 2. Phát hiện tấn công DDoS và SSH Brute Force dựa trên học máy.** Trình bày nguyên lý của cây quyết định, Random Forest và LightGBM, cách biểu diễn lưu lượng bằng flow và các tiêu chí so sánh mô hình. [Bản viết Chương 2](CHUONG_2_PHAT_HIEN_TAN_CONG_BANG_HOC_MAY.md)
- **Chương 3. Xây dựng hệ thống IDS và thực nghiệm.** Trình bày cách huấn luyện và so sánh mô hình trên dữ liệu có nhãn, tích hợp vào IDS và đối chiếu kết quả với hai kịch bản trong mạng máy ảo. [Bản viết Chương 3](CHUONG_3_XAY_DUNG_IDS_VA_THUC_NGHIEM.md)

# CHƯƠNG 1. TỔNG QUAN VỀ TẤN CÔNG DDOS, SSH BRUTE FORCE VÀ HỆ THỐNG PHÁT HIỆN XÂM NHẬP

Muốn xây dựng hệ thống phát hiện, trước hết cần hiểu mỗi dạng tấn công ảnh hưởng đến máy chủ ra sao và có thể quan sát dấu hiệu ở đâu. Chương này bắt đầu từ khái niệm tấn công mạng, sau đó đi vào hai trường hợp mà đồ án nghiên cứu. Với DDoS, nhóm xem xét tình trạng dịch vụ phải xử lý lượng lưu lượng lớn. Với SSH Brute Force, nhóm tìm hiểu các lần xác thực thất bại lặp lại và những gì có thể thấy từ phía mạng hoặc máy chủ. Phần cuối chương giới thiệu IDS để làm rõ hệ thống có thể thu thập những dữ liệu nào. Đây là cơ sở để Chương 2 giải thích cách dùng các dữ liệu đó cho bài toán phân loại.

## 1.1. Khái quát về tấn công mạng

### 1.1.1. Khái niệm tấn công mạng và xâm nhập

- Trình bày riêng khái niệm tấn công mạng và xâm nhập. Theo sau mỗi khái niệm là ví dụ liên quan đến web hoặc SSH.

### 1.1.2. Các dạng tấn công xâm nhập

- Giới thiệu giả mạo, chặn bắt, gây gián đoạn và sửa đổi. Phân biệt tấn công chủ động với thụ động và liên hệ với tính bí mật, tính toàn vẹn, tính sẵn sàng.

### 1.1.3. Một số dạng tấn công mạng điển hình

- Điểm qua một số dạng tấn công mạng thường gặp trước khi trình bày các trường hợp cụ thể.

#### 1.1.3.1. Tấn công bằng mã độc

- Giải thích khái niệm, phân biệt virus, sâu máy tính và Trojan. Minh họa ảnh hưởng của mã độc tống tiền đối với dữ liệu và công việc của người dùng.

#### 1.1.3.2. Tấn công người đứng giữa

- Giải thích hành vi can thiệp vào quá trình trao đổi. Dùng ví dụ gửi biểu mẫu qua mạng để làm rõ tác động đến tính bí mật, tính toàn vẹn và vai trò của xác thực máy chủ.

#### 1.1.3.3. Tấn công bằng kỹ thuật xã hội

- Giải thích cách lợi dụng lòng tin qua email, tin nhắn hoặc cuộc gọi. Phân tích vụ Co-op và vai trò của xác minh danh tính qua kênh độc lập.

## 1.2. Tấn công DDoS

### 1.2.1. Tấn công DoS

- Giải thích mục tiêu của DoS, ảnh hưởng đến người dùng hợp lệ và các tài nguyên mà máy chủ cần để phục vụ yêu cầu. Phân biệt tấn công logic với tấn công gây ngập lụt.

### 1.2.2. Tấn công DDoS

- **a) Giới thiệu** khái niệm DDoS và các vai trò trong mô hình sử dụng botnet.
- **b) Tấn công DDoS trực tiếp** dùng sơ đồ để mô tả lưu lượng từ nhiều nguồn đi thẳng đến hệ thống đích.
- **c) Tấn công DDoS phản xạ** dùng sơ đồ để giải thích vai trò của máy phản xạ và hiện tượng khuếch đại.
- Chuyển từ cách lưu lượng đến đích sang khâu bị quá tải để dẫn vào SYN Flood và HTTP Flood.

#### 1.2.2.1. Tấn công SYN Flood

- **a) Giới thiệu** bắt tay TCP ba bước.
- **b) Kịch bản tấn công** trình bày năm bước từ lúc máy chủ nhận SYN đến khi giải phóng các kết nối chưa hoàn tất đã hết hạn.
- **c) Cách phòng chống** trình bày lọc địa chỉ nguồn, điều chỉnh hàng đợi và thời gian chờ, SYN cache và bảo vệ bằng tường lửa hoặc proxy.

#### 1.2.2.2. Tấn công HTTP Flood

- **a) Giới thiệu** khái niệm, cơ chế quá tải ở tầng ứng dụng và năm dạng tấn công liên quan đến HTTP. Tham khảo bài viết của Nguyễn Hưng trên Vietnix.
- **b) Kịch bản tấn công** trình bày năm bước của một đợt HTTP GET Flood, từ hành động của kẻ tấn công đến cách máy chủ xử lý và hậu quả đối với người dùng hợp lệ.
- **c) Cách phòng chống** trích các biện pháp giới hạn tốc độ, thử thách bảo mật, phân tích hành vi, WAF, CDN và IDS/IPS.

### 1.2.3. Một số phương pháp phòng chống tấn công DDoS

- Trình bày bốn hướng ứng phó gồm chuẩn bị hệ thống, lọc địa chỉ nguồn tại biên mạng, giảm tải trước điểm nghẽn, giám sát và đánh giá sau sự cố. Liên hệ vai trò cảnh báo của IDS trong đồ án.

## 1.3. Tấn công SSH Brute Force

### 1.3.1. Giao thức SSH và quá trình xác thực

- Giới thiệu kênh kết nối SSH, xác thực bằng mật khẩu và xác thực bằng khóa công khai.

### 1.3.2. Tấn công dò mật khẩu SSH

- Trình bày khái niệm, dò theo từ điển và dò vét cạn.
- Mô tả kịch bản minh họa từ phía máy chủ và các dấu hiệu cần theo dõi.
- Minh họa hai nguồn thông tin mà đồ án sử dụng gồm đặc trưng luồng mạng và nhật ký xác thực máy chủ.

### 1.3.3. Một số phương pháp phòng chống SSH Brute Force

- Trình bày xác thực bằng khóa công khai, xác thực nhiều yếu tố, giới hạn số lần thử và phạm vi truy cập, giám sát nhật ký. Liên hệ với vai trò giám sát của IDS trong đồ án.

## 1.4. Tổng quan về hệ thống phát hiện xâm nhập

- Giới thiệu IDS, chức năng cảnh báo và IPS.

### 1.4.1. Kiến trúc

- Minh họa kiến trúc chung của IDS qua sơ đồ thu thập thông tin, phát hiện và phản ứng.

### 1.4.2. Phân loại

#### 1.4.2.1. NIDS/ HIDS

- Giới thiệu NIDS, HIDS và các mô hình bố trí bộ thu mạng hoặc phối hợp với giám sát máy chủ.

#### 1.4.2.2. Các kỹ thuật phát hiện xâm nhập

- Trình bày phát hiện dựa trên chữ ký và dựa trên bất thường, cùng nguyên lý, ưu điểm và hạn chế.

## 1.5. Kết chương

Tổng hợp cơ chế, dấu hiệu và biện pháp phòng chống DDoS, SSH Brute Force, cùng cách phân loại IDS theo nguồn dữ liệu và phương pháp phát hiện. Liên hệ các dấu hiệu cần theo dõi với việc chọn dữ liệu cho từng nhánh của đồ án.

# CHƯƠNG 2. PHÁT HIỆN TẤN CÔNG DDOS VÀ SSH BRUTE FORCE DỰA TRÊN HỌC MÁY

## 2.1. Học máy

### 2.1.1. Giới thiệu

- Nêu khái niệm học máy và lý do học máy được sử dụng trong các bài toán cần học quy luật từ dữ liệu.

### 2.1.2. Ứng dụng của học máy

- Giới thiệu khai phá dữ liệu và nhận dạng mẫu.

### 2.1.3. Các dạng học máy

- Trình bày học có giám sát, học không giám sát và học tăng cường cùng các ví dụ minh họa. Xác định đồ án giải quyết hai bài toán phân loại có giám sát.

### 2.1.4. Một số thuật toán học máy

- Trình bày khái niệm, nguyên lý hoạt động, ưu điểm và hạn chế của cây quyết định, Random Forest và LightGBM.
- Giải thích Gini và độ lợi thông tin ở cây quyết định, lấy mẫu và gộp xác suất ở Random Forest, cập nhật điểm và tìm phép chia ở LightGBM. Dùng số liệu giả định để minh họa các phép tính.

## 2.2. Ứng dụng học máy vào phát hiện DDoS và SSH Brute Force

### 2.2.1. Biểu diễn lưu lượng và xác định bài toán

- Giải thích cách biểu diễn lưu lượng thành flow hai chiều dựa trên bộ năm trường, các đặc trưng đầu vào và nhãn của từng nhánh. Nêu đơn vị quan sát của flow và của sự kiện xác thực SSH.

### 2.2.2. Lựa chọn mô hình và quy trình xử lý

- Giải thích lý do chọn Random Forest và LightGBM để so sánh trên cùng dữ liệu.
- Minh họa quy trình thu thập flow có nhãn, tiền xử lý, chia dữ liệu, huấn luyện và đánh giá. Liên hệ với yêu cầu thống nhất đặc trưng khi triển khai.

### 2.2.3. Các tiêu chí đánh giá

- Trình bày ma trận nhầm lẫn và các chỉ số Accuracy, Precision, Recall, F1-score, FPR, FNR. Giải thích cách đọc các chỉ số trên tập có nhãn và tỷ lệ flow bị đánh dấu trong một lượt thử.

## 2.3. Kết chương

- Tổng hợp cơ sở lý thuyết, cách biểu diễn dữ liệu và căn cứ so sánh hai thuật toán.

# CHƯƠNG 3. XÂY DỰNG HỆ THỐNG IDS VÀ THỰC NGHIỆM

## 3.1. Mô hình hệ thống và môi trường triển khai

- Trình bày sơ đồ bốn máy ảo trên VMware cùng bảng địa chỉ IP và vai trò của Kali Linux, Bot Ubuntu, Victim Ubuntu Server và IDS Ubuntu Desktop.
- Giải thích lý do chọn IDS giám sát mạng theo chế độ thụ động và bổ sung nhật ký xác thực cho nhánh SSH.
- Giới thiệu ba phần của hệ thống gồm huấn luyện mô hình, thu thập lưu lượng và trích xuất đặc trưng, phát hiện và cảnh báo.

## 3.2. Chuẩn bị dữ liệu, huấn luyện và đánh giá mô hình

- Giới thiệu hai nhánh và nguyên tắc dùng chung tập huấn luyện, tập kiểm tra để so sánh Random Forest với LightGBM trong từng nhánh.

### 3.2.1. Nhánh DDoS

#### 3.2.1.1. Dữ liệu đầu vào và khảo sát nhãn

- Giới thiệu 19 tệp CSV của CIC-DDoS2019 và cách notebook Kaggle thống kê số flow theo nhãn.

#### 3.2.1.2. Tiền xử lý và lựa chọn đặc trưng

- Giải thích lý do chọn 46 đặc trưng, chuẩn hóa tên cột và đọc CSV theo khối. Chuyển đặc trưng sang số và điền 0 cho những ô không hợp lệ.
- Dùng ảnh Kaggle để giới thiệu danh sách 46 cột đầu vào của nhánh DDoS và chỉ rõ 45 cột được dùng chung với nhánh SSH.

#### 3.2.1.3. Lấy mẫu, mã hóa nhãn và chia tập dữ liệu

- Trình bày cách lấy 150.000 flow bình thường và 50.000 flow tấn công theo các nhãn gốc. Tách 46 đặc trưng khỏi cột nhãn, mã hóa nhị phân rồi chia tập 80:20 có phân tầng. Dùng bảng để trình bày phân bố hai lớp sau khi chia.

#### 3.2.1.4. Huấn luyện và kết quả trên tập kiểm tra

- So sánh hai mô hình trên cùng tập kiểm tra DDoS qua các chỉ số và ma trận nhầm lẫn. Ghi nhận thời gian huấn luyện và các tệp mô hình được xuất để tích hợp vào IDS.

### 3.2.2. Nhánh SSH Brute Force

#### 3.2.2.1. Dữ liệu đầu vào và lọc nhãn

- Giới thiệu tệp ngày thứ Ba của CICIDS2017 và bước giữ lại `BENIGN` và `SSH-Patator`.

#### 3.2.2.2. Tiền xử lý và lựa chọn đặc trưng

- Mô tả quá trình loại dòng lỗi, loại trùng, chọn 45 đặc trưng và kiểm tra tệp sau khi chuẩn bị.

#### 3.2.2.3. Lấy mẫu, mã hóa nhãn và chia tập dữ liệu

- Giữ toàn bộ mẫu `SSH-Patator`, lấy mẫu lớp bình thường, mã hóa nhãn và chia tập huấn luyện, kiểm tra. Dùng bảng để trình bày phân bố hai lớp sau khi chia.

#### 3.2.2.4. Huấn luyện và kết quả trên tập kiểm tra

- So sánh hai mô hình trên cùng tập kiểm tra SSH qua các chỉ số và ma trận nhầm lẫn. Đọc kết quả theo lớp `SSH-Patator` và nêu các tệp mô hình được lưu để tích hợp vào IDS.

## 3.3. Thu thập lưu lượng và tích hợp hệ thống

- Minh họa hai đường xử lý từ lưu lượng mạng và nhật ký SSH đến bảng điều khiển bằng sơ đồ của đồ án.

### 3.3.1. Thu gói và trích xuất đặc trưng

- Mô tả cách bộ thu Scapy gom gói tin thành flow hai chiều, tính đặc trưng và ghi bản ghi vào tệp CSV để bộ phát hiện đọc theo lô.

### 3.3.2. Chọn nhánh và phân loại

- Đưa flow TCP có cổng đích 22 vào nhánh SSH và các flow còn lại trong phạm vi giám sát vào nhánh DDoS. Bộ phát hiện nạp mô hình và đặc trưng tương ứng rồi lưu kết quả theo lô trong SQLite.

### 3.3.3. Hiển thị cảnh báo và đối chiếu nhật ký SSH

- Trình bày cách bảng điều khiển Flask cập nhật kết quả và hiển thị cảnh báo. Nêu cách Victim và IDS dùng chung `IDS_SSH_AUTH_TOKEN` để xác thực sự kiện nhật ký. Trang SSH hiển thị số lần xác thực thất bại và số flow được mô hình gắn cờ.

## 3.4. Thực nghiệm và kết quả trong mạng máy ảo

**Chuẩn bị môi trường thực nghiệm**

- Giới thiệu Victim, Kali Linux và Bot Ubuntu rồi đến IDS. Hình 3.11 ghi lại địa chỉ và trạng thái Apache2, SSH trên Victim. Hình 3.12 ghi lại địa chỉ của Kali Linux và Bot Ubuntu. Hình 3.13 ghi lại địa chỉ của IDS và hai terminal khởi động bộ thu, bảng điều khiển dùng chung cho hai kịch bản.

### 3.4.1. Thử nghiệm phát hiện DDoS dạng HTTP Flood

- Mô tả Kali là máy khởi đầu lượt thử và Kali cùng Bot Ubuntu là hai nguồn lưu lượng HTTP hướng đến Victim. Trình bày số liệu của từng mô hình cùng hai ảnh bảng điều khiển đã chụp.
- So sánh tỷ lệ flow được gắn cờ trên toàn bộ lượt. Giải thích chỉ số `Last Attack Rate` trên bảng điều khiển tính theo lô gần nhất.

### 3.4.2. Thử nghiệm phát hiện SSH Brute Force

- Mô tả vai trò của Kali, Victim và IDS trong lượt thử SSH. Trình bày số lần xác thực thất bại, số flow được mỗi mô hình gắn cờ và hai ảnh bảng điều khiển đã chụp.
- Nhận xét riêng cảnh báo từ mô hình và cảnh báo từ nhật ký xác thực trong hai lượt thử.

### 3.4.3. Đối chiếu kết quả trên tập kiểm tra và trong mạng máy ảo

- Đối chiếu sai số trên tập kiểm tra có nhãn với tỷ lệ gắn cờ và các cảnh báo xuất hiện trong từng lượt thử VMware. Nêu yêu cầu dùng cùng một tập flow có nhãn để so sánh Accuracy, Precision và Recall trong môi trường máy ảo.

## 3.5. Kết chương

Tổng kết quy trình từ dữ liệu có nhãn đến bốn mô hình được lưu và tích hợp vào IDS. Khái quát kết quả so sánh trên tập kiểm tra và các chức năng đã kiểm chứng trong hai kịch bản VMware. Nêu vai trò của nhật ký xác thực Victim khi đối chiếu với dự đoán của mô hình SSH và phạm vi có thể kết luận từ các lượt thử.

# KẾT LUẬN

Đồ án đã xây dựng hệ thống IDS có thể thu thập lưu lượng, phân loại flow và hiển thị cảnh báo cho hai bài toán DDoS và SSH Brute Force trong mạng máy ảo. Kết quả trên các tập kiểm tra có nhãn cho phép so sánh Random Forest với LightGBM trong từng nhánh. Các lượt thử trong mạng máy ảo xác nhận luồng xử lý từ bộ thu đến bảng điều khiển và cho thấy sự khác biệt giữa cảnh báo dựa trên mô hình với cảnh báo từ nhật ký SSH.

Để đánh giá hiệu quả trên lưu lượng triển khai, cần bổ sung nhãn theo từng flow, kiểm tra nhiều phiên độc lập và đối chiếu cách bộ thu tính đặc trưng với dữ liệu huấn luyện. Với kịch bản web, phép đo thời gian phản hồi sẽ giúp phân tích ảnh hưởng đến dịch vụ. Các thử nghiệm chỉ được thực hiện với máy và mạng thuộc phạm vi cho phép. Nhật ký đưa vào báo cáo cần giới hạn ở thông tin cần thiết để giải thích kết quả.

# NGUỒN DÙNG ĐỂ VIẾT

- Tham khảo bố cục và cách triển khai nội dung về DoS/DDoS, kiến trúc IDS và quy trình học máy từ [báo cáo Nguyễn Đức Linh](<B20DCAT109-Nguyễn Đức Linh-Ứng dụng học máy xây dựng hệ thống IDS phát hiện tấn công DDoS-Báo cáo.docx>).
- Dùng số liệu của nhóm từ [báo cáo huấn luyện DDoS](TRAINING_REPORT_DDOS.md), [báo cáo huấn luyện SSH](SSH_TRAINING_REPORT.md) và [biên bản thử nghiệm](BAO_CAO_DEMO_CUOI_2026-11-04.md).
- Khi viết bản đầy đủ, dẫn nguồn tại đoạn sử dụng và tập hợp vào danh mục tài liệu tham khảo chung ở cuối báo cáo.
