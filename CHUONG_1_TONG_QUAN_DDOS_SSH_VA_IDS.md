# CHƯƠNG 1. TỔNG QUAN VỀ TẤN CÔNG DDOS, SSH BRUTE FORCE VÀ HỆ THỐNG PHÁT HIỆN XÂM NHẬP
## 1.1. Khái quát về tấn công mạng

### 1.1.1. Khái niệm tấn công mạng và xâm nhập

**Tấn công mạng** là hành vi có chủ đích nhằm gây hại cho dữ liệu, tài nguyên hoặc hoạt động của hệ thống thông qua mạng.Những hành động này không chỉ làm gián đoạn hoạt động của hệ thống mà còn có thể dẫn đến mất mát dữ liệu và thông tin nhạy cảm. Chẳng hạn, một đợt DDoS có thể làm máy chủ web quá tải khiến người dùng khó truy cập dịch vụ, dù đối tượng tấn công chưa giành được quyền trên máy chủ. 

**Xâm nhập** là việc truy cập hoặc sử dụng trái phép tài nguyên của hệ thống. Một cuộc tấn công có thể dẫn đến xâm nhập nếu đối tượng lợi dụng điểm yếu của phần mềm hoặc lừa người dùng để có được quyền truy cập. Quyền giành được có thể bị sử dụng để đọc dữ liệu, thay đổi cấu hình hoặc cài phần mềm độc hại. Ví dụ, khi người ngoài đăng nhập SSH bằng tài khoản mà họ không được phép sử dụng, máy chủ đã bị truy cập trái phép. Nếu nhật ký chỉ ghi các lần xác thực thất bại, người quản trị cần kiểm tra thêm để biết có phiên đăng nhập trái phép nào diễn ra hay không.

### 1.1.2. Các dạng tấn công xâm nhập

Có thể phân loại hành vi theo cách nó tác động đến thông tin hoặc dịch vụ.Các dạng sau giúp mô tả những gì xảy ra trong một sự cố.

- **Giả mạo (Fabrication).** Đưa thông tin sai vào hệ thống dưới danh nghĩa của một nguồn hợp lệ, chẳng hạn gửi thông báo giả dưới tên một đơn vị quen thuộc.
- **Chặn bắt (Interception).** Thu thập thông tin đang được trao đổi khi không có quyền, chẳng hạn nghe lén dữ liệu trên đường truyền.
- **Gây gián đoạn (Interruption).** Làm dịch vụ phản hồi chậm hoặc ngừng phục vụ, khiến người dùng hợp lệ gặp khó khăn khi truy cập.
- **Sửa đổi (Modification).** Thay đổi trái phép nội dung đang trao đổi hoặc dữ liệu đã lưu, chẳng hạn làm sai lệch một bản ghi trên máy chủ.

Xét theo cách tác động, **tấn công thụ động (Passive attack)** chủ yếu quan sát hoặc thu thập thông tin trong khi quá trình trao đổi vẫn tiếp diễn. **Tấn công chủ động (Active attack)** can thiệp vào hoạt động của hệ thống, chẳng hạn gửi yêu cầu trái phép hoặc thay đổi dữ liệu. Một sự cố có thể gồm nhiều hành vi. Chẳng hạn, thông tin bị chặn bắt có thể bị dùng trong một lần truy cập trái phép sau đó. DDoS và dò mật khẩu SSH đều là hành vi chủ động vì chúng tạo ra lưu lượng hoặc yêu cầu xác thực mà hệ thống đích phải xử lý. 
Ảnh hưởng của tấn công mạng có thể được xem xét qua ba thuộc tính của an toàn thông tin. **Tính bí mật** yêu cầu thông tin chỉ được tiếp cận bởi người hoặc hệ thống có quyền. Ví dụ, việc đọc trái phép dữ liệu người dùng làm mất tính bí mật. **Tính toàn vẹn** gắn với việc bảo vệ dữ liệu và cấu hình khỏi thay đổi trái phép. Nếu nội dung hoặc cấu hình của website bị chỉnh sửa ngoài phạm vi cho phép thì tính toàn vẹn bị ảnh hưởng. **Tính sẵn sàng** thể hiện khả năng truy cập tài nguyên và sử dụng dịch vụ khi cần. Một website phản hồi chậm hoặc liên tục báo lỗi trong giờ phục vụ là ví dụ về suy giảm tính sẵn sàng. 

### 1.1.3. Một số dạng tấn công mạng điển hình

Các vụ tấn công mạng có thể bắt nguồn từ phần mềm độc hại trên thiết bị, sự can thiệp vào quá trình trao đổi dữ liệu hoặc việc lợi dụng lòng tin của người dùng. Một số dạng thường gặp gồm các trường hợp dưới đây.

- Tấn công bằng mã độc
- Tấn công bằng kỹ thuật xã hội, chẳng hạn lừa đảo qua thư điện tử
- Giả mạo địa chỉ mạng
- Nghe lén trên đường truyền
- Tấn công người đứng giữa

#### 1.1.3.1. Tấn công bằng mã độc

Mã độc là phần mềm hoặc đoạn mã được tạo ra để gây hại cho dữ liệu hoặc hoạt động của hệ thống. Khi chạy trên thiết bị, mã độc có thể thu thập thông tin, thay đổi tệp hoặc cản trở người dùng làm việc. Tác động cụ thể phụ thuộc vào mục đích của mã độc và quyền mà nó có trên thiết bị.

Có thể phân biệt một số dạng mã độc dựa vào cách chúng xuất hiện hoặc lan truyền. 

- **Virus** bám vào tệp hoặc chương trình khác và có thể lây lan khi tệp hoặc chương trình đó được chạy.
- **Sâu máy tính (Worm)** có thể tự nhân bản và lan sang các thiết bị khác qua mạng.
- **Trojan** thường giả dạng một chương trình có vẻ hữu ích để người dùng cài đặt hoặc chạy.

Tùy mục đích, các dạng mã độc này có thể được dùng để thu thập thông tin, phá hoại dữ liệu hoặc chiếm quyền điều khiển thiết bị.

Ví dụ: một máy tính dùng để lưu hồ sơ làm việc bị nhiễm mã độc tống tiền. Mã độc có thể mã hóa các tệp mà nó có quyền truy cập rồi hiển thị thông báo đòi tiền chuộc. Máy tính vẫn có thể hoạt động, nhưng nhân viên không mở được các hồ sơ cần dùng. Nếu nhiều người cùng phụ thuộc vào kho hồ sơ đó, việc mất quyền truy cập dữ liệu có thể làm gián đoạn cả quy trình làm việc. Trong tình huống này, người quản trị có thể đối chiếu thời điểm nhiều tệp bị thay đổi với nhật ký của thiết bị để xác định phạm vi ảnh hưởng

#### 1.1.3.2. Tấn công người đứng giữa

Tấn công người đứng giữa (Man-in-the-Middle) xảy ra khi một bên thứ ba xen vào quá trình trao đổi giữa hai bên để chặn bắt hoặc thay đổi dữ liệu. Hai bên có thể vẫn tin rằng mình đang trao đổi trực tiếp với nhau nên việc gửi và nhận dữ liệu tiếp tục diễn ra. 

Trong một phiên làm việc qua mạng, máy khách cần biết mình đang trao đổi với đúng máy chủ và nội dung đến đích còn nguyên vẹn. Nếu danh tính của đầu bên kia chưa được xác thực đầy đủ, máy khách có thể tiếp tục gửi dữ liệu trong một phiên trao đổi bị can thiệp. Khi bên thứ ba chỉ đọc nội dung, ảnh hưởng trước hết nằm ở tính bí mật. Khi dữ liệu bị sửa rồi chuyển tiếp, bên nhận có thể xử lý thông tin sai và đưa ra quyết định dựa trên nội dung đã bị thay đổi.

Chẳng hạn, một nhân viên gửi biểu mẫu cập nhật thông tin liên hệ tới cổng nội bộ qua kết nối thiếu cơ chế bảo vệ phù hợp. Bên thứ ba có thể đọc dữ liệu cá nhân trong biểu mẫu hoặc thay đổi nội dung trước khi biểu mẫu đến máy chủ. Người gửi vẫn có thể nhận được phản hồi và tưởng rằng thông tin đã được lưu đúng. Trong ví dụ này, kết nối HTTPS với chứng chỉ máy chủ được kiểm tra đúng giúp xác thực đầu bên kia và bảo vệ dữ liệu trên đường truyền.

#### 1.1.3.3. Tấn công bằng kỹ thuật xã hội

Tấn công bằng kỹ thuật xã hội (Social Engineering) là hình thức lợi dụng lòng tin của người dùng để khiến họ tiết lộ thông tin hoặc thực hiện một yêu cầu có thể dẫn đến truy cập trái phép. Đối tượng tấn công có thể mạo danh người quen, đồng nghiệp hoặc người có thẩm quyền để làm cho yêu cầu có vẻ hợp lệ.

Hành vi này có thể diễn ra qua thư điện tử, tin nhắn hoặc cuộc gọi. Người nhận thường đánh giá yêu cầu dựa trên danh tính của người gửi và bối cảnh công việc. Một yêu cầu có vẻ quen thuộc hoặc có vẻ cần xử lý gấp có thể khiến người nhận bỏ qua việc xác minh. Nếu yêu cầu được làm theo, hậu quả có thể là lộ dữ liệu, thay đổi quyền truy cập hoặc phê duyệt một thao tác ngoài thẩm quyền.

Một ví dụ điển hình là vụ tấn công vào nhà bán lẻ Co-op của Anh vào tháng 4 năm 2025. Theo phần trình bày của đại diện Co-op trước Hạ viện Anh, đối tượng tấn công đã mạo danh một nhân viên qua điện thoại để yêu cầu đặt lại thông tin đăng nhập. Tài khoản sau đó bị sử dụng để truy cập trái phép vào hệ thống. Trong báo cáo bán niên, Co-op ước tính sự gián đoạn do vụ tấn công làm giảm doanh thu khoảng 206 triệu bảng Anh trong nửa đầu năm 2025.

Ở vụ Co-op, yêu cầu đặt lại thông tin đăng nhập thuộc một quy trình hỗ trợ bình thường. Rủi ro xuất hiện ở bước xác nhận người có quyền yêu cầu đặt lại tài khoản. Khi nhận một yêu cầu tương tự, bộ phận hỗ trợ có thể xác minh danh tính qua kênh độc lập theo quy trình của doanh nghiệp. Chẳng hạn, nhân viên hỗ trợ có thể liên hệ lại qua thông tin đã lưu trong danh bạ nội bộ. Việc diễn tập những tình huống như vậy giúp nhân viên biết lúc nào cần tạm dừng xử lý và báo cho người phụ trách an toàn thông tin.

## 1.2. Tấn công DDoS

Để hiểu tấn công DDoS, trước hết cần tìm hiểu khái niệm tấn công từ chối dịch vụ (DoS) và cách dạng tấn công này làm gián đoạn dịch vụ. Từ đó, có thể thấy yếu tố phân tán làm thay đổi cách lưu lượng gây hại đến hệ thống đích như thế nào.

### 1.2.1. Tấn công DoS

Tấn công từ chối dịch vụ (Denial of Service, DoS) là hành vi có chủ đích nhằm làm suy giảm khả năng truy cập tài nguyên hoặc sử dụng dịch vụ của người dùng hợp lệ. Tùy mức độ ảnh hưởng, dịch vụ có thể phản hồi chậm, chỉ đáp ứng được một phần yêu cầu hoặc ngừng hoạt động. Chẳng hạn, máy chủ web vẫn có thể tiếp nhận kết nối nhưng trả nội dung quá chậm khiến trình duyệt hết thời gian chờ. Khi đó, khả năng phục vụ đã suy giảm dù máy chủ vẫn đang hoạt động.

Trong mô hình máy khách và máy chủ, mỗi yêu cầu đến đều có thể tiêu tốn một phần tài nguyên. Đường truyền cần băng thông để chuyển gói tin, hệ điều hành cần bộ nhớ để theo dõi các kết nối và ứng dụng cần năng lực xử lý để tạo phản hồi. Khi một trong các tài nguyên này bị quá tải, yêu cầu mới có thể phải chờ hoặc bị bỏ qua. Một lỗi phần mềm cũng có thể làm riêng dịch vụ ngừng đáp ứng dù đường truyền và các dịch vụ khác vẫn hoạt động.

Xét theo nguyên nhân trực tiếp làm gián đoạn dịch vụ, có thể chia các ví dụ về DoS thành hai nhóm.

- **Tấn công logic (khai thác lỗi xử lý).** Hành vi này lợi dụng lỗi trong phần mềm hoặc trong cách hệ thống xử lý dữ liệu đầu vào. Khi gặp dữ liệu mà phần mềm xử lý sai, tiến trình cung cấp dịch vụ có thể gặp lỗi hoặc dừng hoạt động. Mức độ ảnh hưởng phụ thuộc vào lỗi và thành phần bị tác động.
  Ví dụ, trong tấn công **Ping of Death**, hệ thống có lỗ hổng có thể ngừng đáp ứng khi xử lý gói ICMP vượt kích thước cho phép.

- **Tấn công gây ngập lụt (Flooding).** Hành vi này gây tải bằng các gói tin, kết nối hoặc yêu cầu đến vượt quá khả năng phục vụ. Hậu quả phụ thuộc vào tài nguyên chịu tải. Khi đường truyền bị chiếm dụng, gói của người dùng hợp lệ có thể bị trễ hoặc mất. Khi ứng dụng bị quá tải, yêu cầu có thể tới nơi nhưng phải chờ lâu mới được xử lý.

Khi lưu lượng gây gián đoạn đến từ nhiều nguồn phân tán, trường hợp đó được gọi là tấn công DDoS.

### 1.2.2. Tấn công DDoS

**a) Giới thiệu**

Tấn công từ chối dịch vụ phân tán (Distributed Denial of Service, DDoS) là một dạng DoS trong đó lưu lượng gây hại đến hệ thống đích từ nhiều nguồn phân tán. Mỗi nguồn đóng góp một phần lưu lượng. Khi các luồng này cùng dồn về một dịch vụ, tổng lượng gói tin, kết nối hoặc yêu cầu có thể vượt quá khả năng phục vụ của hệ thống. Hậu quả là người dùng hợp lệ có thể phải chờ lâu, gặp lỗi hoặc không truy cập được dịch vụ. Vì lưu lượng đến từ nhiều nơi, việc xử lý một nguồn riêng lẻ thường chỉ làm giảm một phần tải mà hệ thống đích phải chịu.

Thông thường DDoS gồm có 3 thành phần:
-	Master hay Handler: Chương trình dùng để điều khiển.
-	Slave hay zombie, bot là các máy tính bị cài đặt hay lây nhiễm các chương trình nguy hiểm và bị điều khiển bởi các master/ handler.
-	Victim: Những mục tiêu bị tấn công từ chối dịch vụ.


Xét theo đường đi của lưu lượng, có thể chia mô hình DDoS thành hai dạng chính. Ở dạng trực tiếp, các nguồn phát gửi lưu lượng thẳng tới hệ thống đích. Ở dạng phản xạ, lưu lượng dồn về đích là các gói phản hồi của những hệ thống trung gian.

**b) Tấn công DDoS trực tiếp**


<p align="center">
  <img src="reports/figures/ddos_direct_diagram_clear.png" alt="Kiến trúc DDoS trực tiếp với nhiều bot gửi lưu lượng thẳng đến máy chủ" width="560">
</p>

*Hình 1.1. Tấn công DDoS trực tiếp.*

Trong kiểu tấn công này, kẻ tấn công trực tiếp gửi các yêu cầu tấn công đến hệ thống mục tiêu. Kẻ tấn công chiếm quyền điều khiển của một số lượng lớn máy tính thông qua internet (có thể thông qua backdoor hoặc các phương pháp cài mã độc), cài đặt các trình điều khiển tự động và biến các máy này thành các "bot". Những bot này tạo thành một mạng botnet, từ đó thực hiện các cuộc tấn công vào hệ thống nạn nhân. Kẻ tấn công có 
thể giao tiếp với các bot qua các kênh như IRC, HTTP.... Các bot trong botnet sẽ đồng loạt gửi các yêu cầu giả mạo đến nạn nhân, làm tắc nghẽn tài nguyên của hệ thống và gây gián đoạn dịch vụ. 


**c) Tấn công DDoS phản xạ**

Hình 1.2 minh họa DDoS gián tiếp hay phản xạ. Các thiết bị mang nhãn *Reflector* là những máy trung gian gửi phản hồi về máy chủ đích.

<p align="center">
  <img src="reports/figures/ddos_reflection_diagram_clear.png" alt="Kiến trúc DDoS phản xạ với một lớp máy trung gian giữa các bot và máy chủ đích" width="560">
</p>

*Hình 1.2. Tấn công DDoS phản xạ.* 

Tấn công này sử dụng các Reflector để gián đoạn tấn công vào mục tiêu. Kẻ tấn công sử dụng quyền điều khiển các botnet và gửi yêu cầu giả mạo đến các máy Reflector, với địa chỉ là địa chỉ của hệ thống nạn nhân. Các Reflector sẽ trả lời yêu cầu này và gửi phản hồi đến mục tiêu hệ thống, tạo ra tấn công dữ liệu lớn. Khi số lượng yêu cầu giả mạo rất lớn, các phản hồi từ các Reflector sẽ gây ngập băng thông hoặc làm cạn kiệt tài nguyên của máy nạn nhân,dẫn đến việc cung cấp dịch vụ cho người dùng bị chấm dứt. Kẻ tấn công thường lợi dụng các máy chủ Reflector như DNS hay NTP để việc tấn công trở nên thuận lợi hơn. Do các bot trong botnet có thể phân tán trên toàn cầu, làm cho việc phát hiện và truy vết kẻ tấn công thực sự trở nên khó khăn. Các yêu cầu đến từ nhiều nguồn khác nhau, khiến cho việc xác định kẻ tấn công tở nên phức tạp. 

Hai mô hình trên giải thích lưu lượng DDoS đến đích theo đường nào. Để hiểu vì sao dịch vụ bị gián đoạn, cần xem lưu lượng gây quá tải ở khâu nào của hệ thống. Hai kỹ thuật dưới đây minh họa hai trường hợp thường gặp. SYN Flood tác động đến khâu thiết lập kết nối TCP, còn HTTP Flood gây tải ở khâu xử lý yêu cầu web.

#### 1.2.2.1. Tấn công SYN Flood

**a) Giới thiệu**

SYN Flood là một kỹ thuật tấn công từ chối dịch vụ nhắm vào giai đoạn thiết lập kết nối TCP. **SYN** là cờ điều khiển dùng để đồng bộ số thứ tự ban đầu giữa hai đầu kết nối. Khi máy khách mở một kết nối TCP thông thường đến máy chủ, quá trình bắt tay diễn ra qua ba bước như minh họa.
<p align="center">
  <img src="reports/figures/tcp_three_way_handshake_white.png" alt="Bắt tay TCP ba bước với SYN, SYN-ACK và ACK" width="560">
</p>

*Hình 1.3. Quá trình bắt tay ba bước của TCP.*

1. **SYN.** Máy khách gửi yêu cầu mở kết nối, kèm số thứ tự ban đầu của mình.
2. **SYN-ACK.** Máy chủ xác nhận yêu cầu và gửi số thứ tự ban đầu của phía máy chủ. Trong lúc chờ phản hồi cuối, kết nối đang ở trạng thái chưa hoàn tất và máy chủ có thể lưu thông tin tạm trong hàng đợi kết nối đang chờ (SYN backlog).
3. **ACK.** Máy khách xác nhận phản hồi của máy chủ. Khi nhận được ACK hợp lệ, máy chủ chuyển kết nối sang trạng thái đã thiết lập. Hai bên có thể tiếp tục trao đổi dữ liệu qua kết nối đó.

**b) Kịch bản tấn công**

> Kịch bản tấn công SYN Flood được minh họa trên Hình 1.1 (b) gồm các bước sau:
>
> (1) Kẻ tấn công gửi một lượng lớn yêu cầu mở kết nối (SYN-REQ) đến máy nạn nhân.
>
> (2) Nhận được yêu cầu mở kết nối, máy nạn nhân lưu yêu cầu kết nối vào Bảng kết nối trong bộ nhớ.
>
> (3) Máy nạn nhân sau đó gửi xác nhận kết nối (SYN-ACK) đến kẻ tấn công.
>
> (4) Do kẻ tấn công không gửi lại xác nhận kết nối ACK, nên máy nạn nhân vẫn phải lưu tất cả các yêu cầu mở kết nối chưa được xác nhận trong Bảng kết nối. Khi Bảng kết nối bị điền đầy thì các yêu cầu mở kết nối mới của người dùng hợp pháp sẽ bị từ chối.
>
> (5) Máy nạn nhân chỉ có thể xóa một yêu cầu mở kết nối chưa được xác nhận khi nó hết hạn (timed-out).

Hình 1.1 (b) là số hình trong báo cáo gốc của Nguyễn Đức Linh. Hình tương ứng trong báo cáo này là Hình 1.4.

Do kẻ tấn công sử dụng địa chỉ giả mạo hoặc địa chỉ không có thực làm địa chỉ nguồn (Source IP) trong gói tin IP của yêu cầu mở kết nối, nên xác nhận kết nối SYN-ACK gửi từ máy nạn nhân không thể đến đích. Đồng thời, kẻ tấn công cố tình tạo một lượng rất lớn yêu cầu mở kết nối dở dang để chúng điền đầy Bảng kết nối. Hậu quả là máy nạn nhân không thể chấp nhận yêu cầu mở kết nối của những người dùng khác. Tấn công SYN Flood làm cạn kiệt tài nguyên bộ nhớ Bảng kết nối của máy nạn nhân, đồng thời có thể làm máy nạn nhân ngừng hoạt động và gây nghẽn đường truyền mạng.

<p align="center">
  <img src="reports/figures/syn_flood_handshake_incomplete.png" alt="Máy chủ nhận gói SYN và gửi SYN-ACK trong một tình huống SYN Flood" width="560">
</p>

*Hình 1.4. Luồng gói SYN và SYN-ACK trong một tình huống SYN Flood.*
<!-- Bổ sung nguồn gốc của ảnh khi hoàn thiện bản Word. -->

**c) Cách phòng chống**

> Nhiều biện pháp phòng chống tấn công SYN Flood được đề xuất, nhưng cho đến hiện nay chưa có giải pháp nào có khả năng ngăn chặn triệt để dạng tấn công này. Do vậy, để phòng chống tấn công SYN Flood hiệu quả, cần kết hợp các biện pháp sau:
>
> - Sử dụng kỹ thuật lọc địa chỉ giả mạo (Spoofed IP Filtering): Kỹ thuật này đòi hỏi chỉnh sửa giao thức TCP/IP nhằm không cho phép kẻ tấn công giả mạo địa chỉ.
> - Tăng kích thước Bảng kết nối: Tăng kích thước Bảng kết nối cho phép tăng khả năng chấp nhận các yêu cầu mở kết nối.
> - Giảm thời gian chờ (SYN-RECEIVED Timer): Các yêu cầu mở kết nối chưa được xác nhận sẽ bị xóa sớm hơn khi thời gian chờ ngắn hơn.
> - Sử dụng SYN cache: SYN cache thay mặt máy chủ tiếp nhận yêu cầu mở kết nối và yêu cầu này chỉ được cấp phát không gian nhớ đầy đủ khi nó được xác nhận.
> - Sử dụng tường lửa và Proxy: Tường lửa và proxy có khả năng nhận dạng các địa chỉ IP nguồn là địa chỉ không có thực, đồng thời chúng có khả năng tiếp nhận yêu cầu mở kết nối, chờ đến khi có xác nhận mới chuyển cho máy chủ đích.

#### 1.2.2.2. Tấn công HTTP Flood

**a) Giới thiệu**

HTTP Flood là một kiểu tấn công từ chối dịch vụ phân tán DDoS nhắm vào Lớp Application Layer (Lớp Ứng dụng) trong mô hình OSI. Mục tiêu của kẻ tấn công là làm quá tải máy chủ web (web server) hoặc ứng dụng web bằng cách gửi một lượng cực lớn các yêu cầu HTTP (Giao thức truyền tải siêu văn bản), thường là các yêu cầu GET hoặc POST, có vẻ hoàn toàn hợp lệ.

Việc này dẫn đến tình trạng cạn kiệt tài nguyên xử lý của máy chủ như CPU, bộ nhớ RAM và số lượng kết nối tối đa. Khi máy chủ không còn khả năng phục vụ các yêu cầu từ người dùng thật, website sẽ trở nên không khả dụng, gây ra tình trạng từ chối dịch vụ.

SYN Flood và HTTP Flood gây quá tải ở hai khâu khác nhau. Với SYN Flood, nhiều kết nối TCP chưa hoàn tất có thể chiếm chỗ trong hàng đợi, khiến máy chủ khó tiếp nhận kết nối mới. Với HTTP Flood, người dùng vẫn có thể mở kết nối nhưng ứng dụng web phải xử lý quá nhiều yêu cầu HTTP, dẫn đến phản hồi chậm hoặc lỗi. Ứng dụng có thể quá tải ngay cả khi đường truyền vẫn còn băng thông.

Cơ chế hoạt động của tấn công HTTP Flood tương đối đơn giản nhưng lại rất hiệu quả.Kẻ tấn công thường sử dụng một botnet (mạng lưới máy tính ma) – tức là một mạng lưới gồm nhiều máy tính đã bị chiếm quyền điều khiển từ xa. Các bot trong botnet này sẽ được lệnh đồng loạt gửi hàng loạt yêu cầu HTTP đến máy chủ web mục tiêu.

Khi web server phải cố gắng xử lý từng yêu cầu giả mạo này, tài nguyên máy chủ (CPU, RAM, kết nối) sẽ nhanh chóng bị tiêu tốn. Đến một ngưỡng nhất định, máy chủ sẽ bị quá tải, trở nên chậm chạp, không phản hồi (treo) hoặc thậm chí là sập hoàn toàn. Kết quả cuối cùng là người dùng hợp lệ không thể truy cập vào website, dẫn đến tình trạng từ chối dịch vụ.

Một số dạng tấn công gây từ chối dịch vụ liên quan đến HTTP gồm:

- **HTTP GET Flood.** Nhiều yêu cầu GET làm tăng tải truy xuất tài nguyên và gửi dữ liệu phản hồi.
- **HTTP POST Flood.** Nhiều yêu cầu POST làm tăng khối lượng dữ liệu mà ứng dụng phải tiếp nhận và xử lý.
- **Slowloris.** Các yêu cầu HTTP chưa hoàn tất khiến máy chủ phải duy trì nhiều kết nối ở trạng thái chờ.
- **HTTP Amplification.** Tải được khuếch đại khi một yêu cầu nhỏ làm phát sinh phản hồi lớn, khiến máy chủ phải gửi nhiều dữ liệu hơn.
- **HTTP Botnet Attack.** Lưu lượng HTTP đến từ nhiều thiết bị bị điều khiển, khiến máy chủ phải xử lý lượng yêu cầu lớn từ nhiều nguồn.


**b) Kịch bản tấn công**

(1) Kẻ tấn công sử dụng nhiều nguồn để gửi đồng thời các yêu cầu HTTP GET đến cùng một máy chủ web.

(2) Nhận được các yêu cầu này, máy chủ tìm tài nguyên tương ứng và chuẩn bị nội dung trả về cho từng máy khách.

(3) Do số yêu cầu đến vượt khả năng xử lý của máy chủ, các yêu cầu chưa được phục vụ bắt đầu dồn lại.

(4) Người dùng hợp lệ vẫn có thể kết nối đến máy chủ và gửi yêu cầu. Yêu cầu của họ cũng phải chờ đến lượt xử lý nên trang web phản hồi chậm.

(5) Nếu máy chủ vẫn quá tải, một số yêu cầu có thể hết thời gian chờ hoặc nhận phản hồi lỗi. Khi đó, người dùng có thể không truy cập được nội dung cần thiết.

<p align="center">
  <img src="reports/figures/http_flood_concept.png" alt="Nhiều máy gửi yêu cầu HTTP GET tới máy chủ web" width="560">
</p>

*Hình 1.5. Minh họa HTTP Flood hướng tới máy chủ web từ nhiều nguồn.*

Để kiểm tra hiện tượng này, người quản trị có thể đối chiếu số yêu cầu trong nhật ký truy cập với thời gian phản hồi và tỷ lệ lỗi trong cùng khoảng thời gian.

**c) Cách phòng chống**

> Để chống lại các cuộc tấn công HTTP Flood, có nhiều biện pháp từ cơ bản đến nâng cao. Hiệu quả của mỗi phương pháp phụ thuộc vào quy mô và độ tinh vi của cuộc tấn công.
>
> **Giới hạn tốc độ yêu cầu**: Cơ chế của phương pháp giới hạn tốc độ yêu cầu là thiết lập giới hạn số lượng yêu cầu mà một địa chỉ IP hoặc một session (phiên làm việc) được phép gửi đến máy chủ trong một khoảng thời gian nhất định (ví dụ, 100 yêu cầu/phút).
>
> **Sử dụng thử thách bảo mật**: Đối với phương pháp sử dụng thử thách bảo mật, khi phát hiện lưu lượng đáng ngờ, hệ thống sẽ yêu cầu client (máy khách) thực hiện một thử thách để chứng minh là người dùng thật.
>
> **Phân tích hành vi nâng cao**: Phân tích hành vi nâng cao là phương pháp sử dụng các thuật toán, bao gồm cả AI (Trí tuệ nhân tạo) và Machine Learning (Học máy), để phân tích hành vi truy cập. Hệ thống sẽ học các mẫu hành vi bình thường của người dùng thật và phát hiện các dấu hiệu bất thường của bot (ví dụ: Tần suất yêu cầu, loại yêu cầu, thứ tự duyệt trang, thông tin User-Agent không nhất quán).
>
> **Sử dụng tường lửa ứng dụng Web (WAF)**: Firewall – WAF là một giải pháp bảo mật được thiết kế chuyên biệt để kiểm tra, phân tích và lọc các yêu cầu HTTP/HTTPS độc hại trước khi chúng đến máy chủ web.
>
> **Sử dụng mạng phân phối nội dung (CDN)**: CDN phân tán bản sao cache (bộ nhớ đệm) của website trên nhiều máy chủ đặt tại các vị trí địa lý khác nhau. Khi người dùng truy cập, họ sẽ được điều hướng đến máy chủ CDN gần nhất.
>
> **Thiết lập hệ thống IDS (Intrusion Detection Systems) và IPS (Intrusion Prevention Systems)**: IDS và IPS là hai giải pháp bảo mật quan trọng, trong đó, IDS có nhiệm vụ giám sát lưu lượng mạng để phát hiện các dấu hiệu tấn công hoặc hành vi bất thường còn IPS sẽ chủ động chặn lại các cuộc tấn công đã được xác định nguy hiểm.

Trong thực nghiệm của nhóm, lưu lượng HTTP Flood đến từ hai máy cùng hướng đến dịch vụ web trên máy Victim. Kịch bản này minh họa đặc điểm phân tán của DDoS trực tiếp ở tầng ứng dụng. Môi trường và kết quả được trình bày ở Chương 3.

### 1.2.3. Một số phương pháp phòng chống tấn công DDoS

Việc phòng chống DDoS phụ thuộc vào vị trí xảy ra quá tải và thời điểm áp dụng biện pháp. Trước sự cố, đơn vị vận hành có thể chuẩn bị ở cả máy chủ và biên mạng. Khi có dấu hiệu bất thường, cần xác định điểm nghẽn để chọn nơi xử lý phù hợp. Chẳng hạn, quá tải ở ứng dụng web có thể được xử lý tại thành phần tiếp nhận yêu cầu, còn đường truyền bị bão hòa thường cần sự phối hợp của nhà cung cấp kết nối. 

**1) Chuẩn bị hệ thống trước sự cố.** Đơn vị vận hành cần xác định những dịch vụ phải cung cấp qua mạng, tắt các dịch vụ không sử dụng và cập nhật bản vá cho các thành phần đang hoạt động. Việc chuẩn bị cũng bao gồm ghi nhận mức sử dụng đường truyền, thời gian phản hồi và số yêu cầu lỗi trong điều kiện bình thường, kể cả vào giờ cao điểm. Những số liệu này giúp đánh giá mức độ bất thường khi tải tăng.

**2) Lọc địa chỉ nguồn tại biên mạng.** Bộ định tuyến có thể kiểm tra địa chỉ nguồn của gói tin dựa trên dải địa chỉ mà mạng gửi được phép sử dụng. Chẳng hạn, nhà cung cấp kết nối có thể loại bỏ gói tin nhận từ một mạng khách hàng khi địa chỉ nguồn nằm ngoài dải địa chỉ đã cấp cho mạng đó. Việc lọc ở vị trí này giúp ngăn lưu lượng mang địa chỉ giả mạo phát tán sang các mạng khác và hạn chế một số cuộc tấn công phản xạ. Với lưu lượng đến từ các địa chỉ hợp lệ, người vận hành cần xem thêm dấu hiệu về lưu lượng và mức tải của dịch vụ.

**3) Giảm tải trước điểm nghẽn.** Khi quá tải tập trung ở một dịch vụ, giới hạn tốc độ tại thành phần tiếp nhận có thể giảm số yêu cầu chuyển đến ứng dụng trong cùng một khoảng thời gian. Giới hạn cần phù hợp với mức truy cập hợp lệ để người dùng vẫn có thể sử dụng dịch vụ. Nếu đường truyền vào máy chủ đã bão hòa, các gói bị loại tại máy chủ vẫn chiếm băng thông trên đoạn đường vừa đi qua. Khi đó, cần phối hợp với nhà cung cấp kết nối để lọc hoặc giảm tải ở phía trước điểm nghẽn. Hiệu quả giảm tải có thể được kiểm tra qua thời gian phản hồi và khả năng phục vụ yêu cầu hợp lệ.

**4) Giám sát, cảnh báo và đánh giá sau sự cố.** IDS có thể phân tích lưu lượng mạng để nhận biết dấu hiệu bất thường và ghi lại thời điểm cảnh báo. Người vận hành có thể dùng thời điểm này để đối chiếu với số liệu đường truyền, nhật ký truy cập và tình trạng phản hồi của dịch vụ. Việc đối chiếu giúp khoanh vùng sự cố và chọn nơi cần giảm tải. Kiến trúc và vai trò của IDS được trình bày ở mục 1.4.

Khi dịch vụ ổn định trở lại, đơn vị vận hành có thể kiểm tra khả năng truy cập của người dùng, lưu lại nhật ký và rà soát tác động của những biện pháp đã áp dụng. Kết quả rà soát giúp điều chỉnh cách cảnh báo và quy trình phối hợp cho các sự cố sau. 

## 1.3. Tấn công SSH Brute Force

Dịch vụ SSH cho phép người quản trị làm việc trên máy chủ từ xa. Khi dịch vụ cho phép xác thực bằng mật khẩu, tài khoản đăng nhập cũng có thể trở thành mục tiêu của hành vi dò đoán. Để hiểu cách nhận biết hành vi này, trước hết cần xem SSH bảo vệ kết nối ra sao và máy chủ xác định quyền đăng nhập ở bước nào.

### 1.3.1. Giao thức SSH và quá trình xác thực

SSH (Secure Shell) là giao thức cung cấp khả năng đăng nhập từ xa qua một kênh được bảo vệ. Chẳng hạn, người quản trị có thể dùng SSH để kiểm tra các tiến trình, đọc nhật ký hoặc bảo trì máy chủ từ máy cá nhân. RFC 4251 mô tả kiến trúc của SSH qua ba thành phần. Khi người dùng đăng nhập từ xa, mỗi thành phần đảm nhiệm một công việc khác nhau.

1. **Thiết lập kênh bảo mật.** Máy khách và máy chủ thỏa thuận các thuật toán bảo mật và thiết lập khóa phiên. Máy khách kiểm tra danh tính của máy chủ dựa trên khóa máy chủ mà nó tin cậy. Sau khi thiết lập kênh, dữ liệu trao đổi được mã hóa và kiểm tra tính toàn vẹn để phát hiện thay đổi trên đường truyền.
2. **Xác thực người dùng.** Máy khách gửi yêu cầu xác thực trong kênh đã thiết lập. Máy chủ kiểm tra tài khoản và phương thức xác thực theo chính sách truy cập. Tùy chính sách đó, một kết nối có thể chứa nhiều lần xác thực trước khi máy chủ chấp nhận hoặc kết thúc kết nối.
3. **Mở kênh làm việc.** Sau khi xác thực thành công, người dùng có thể mở kênh để làm việc với máy chủ, chẳng hạn mở phiên dòng lệnh. Những thao tác thực hiện được phụ thuộc vào quyền của tài khoản.

Với **xác thực bằng mật khẩu**, máy chủ kiểm tra mật khẩu mà người dùng gửi qua kênh mã hóa. Với **xác thực bằng khóa công khai**, khóa công khai được cấp quyền cho tài khoản trên máy chủ. Máy khách dùng khóa riêng để tạo chữ ký số và máy chủ dùng khóa công khai tương ứng để xác minh chữ ký. Khóa riêng được giữ ở phía máy khách. Hai phương thức này được mô tả trong RFC 4252.

Việc bảo vệ dữ liệu trên đường truyền và việc quyết định ai được phép đăng nhập là hai công việc riêng. Một kết nối có thể thiết lập kênh mã hóa thành công rồi vẫn bị từ chối ở bước xác thực người dùng. Hành vi dò mật khẩu khai thác khả năng gửi yêu cầu xác thực đến máy chủ. Đây là lý do máy chủ có thể ghi nhận mật khẩu sai trong khi bộ thu mạng chỉ quan sát được các đặc điểm bên ngoài của luồng trao đổi.

### 1.3.2. Tấn công dò mật khẩu SSH

**a) Giới thiệu**

SSH Brute Force là hành vi thử lặp lại mật khẩu nhằm giành quyền truy cập vào một tài khoản qua dịch vụ SSH. Nếu tìm được mật khẩu hợp lệ và hoàn tất các bước xác thực mà máy chủ yêu cầu, kẻ tấn công có thể sử dụng các quyền của tài khoản đó. Mức độ ảnh hưởng phụ thuộc vào quyền được cấp. Chẳng hạn, việc chiếm được tài khoản quản trị có thể dẫn đến thay đổi cấu hình hoặc truy cập dữ liệu của nhiều người dùng.

Các yêu cầu trong quá trình dò mật khẩu đi qua cơ chế xác thực thông thường của SSH. Nếu dịch vụ cho phép dùng mật khẩu, máy chủ tiếp nhận yêu cầu, kiểm tra thông tin đăng nhập và trả về kết quả. Mật khẩu dễ đoán làm tăng khả năng truy cập trái phép, đặc biệt khi nó là điều kiện xác thực duy nhất của tài khoản.

Xét theo cách lựa chọn mật khẩu, có thể phân biệt hai dạng thường gặp.

- **Dò theo từ điển** tập trung vào một nhóm mật khẩu có khả năng được sử dụng. Hình thức này dựa trên việc người dùng thường chọn mật khẩu quen thuộc hoặc dễ nhớ.
- **Dò vét cạn** xét các tổ hợp trong một phạm vi xác định. Phạm vi càng rộng thì càng có nhiều khả năng phải xét, vì vậy thời gian cần thiết cũng tăng.

Trong đồ án, thuật ngữ SSH Brute Force được dùng theo nghĩa rộng để chỉ hành vi thử mật khẩu lặp lại qua SSH. Cách gọi này phù hợp với nội dung giám sát vì nhật ký có thể cho thấy các lần xác thực thất bại nối tiếp nhau, còn cách lựa chọn mật khẩu thường không thể suy ra từ những sự kiện đó. MITRE ATT&CK mô tả hành vi dò đoán mật khẩu trực tiếp qua dịch vụ ở kỹ thuật T1110.001.

**b) Kịch bản minh họa**

Giả sử máy chủ cho phép đăng nhập SSH bằng mật khẩu. Từ phía máy chủ, một tình huống dò mật khẩu có thể diễn ra như sau.

(1) Máy chủ tiếp nhận kết nối SSH. Sau khi kênh bảo mật được thiết lập, máy chủ nhận yêu cầu xác thực cho tài khoản được khai báo.

(2) Khi mật khẩu không hợp lệ, máy chủ từ chối yêu cầu. Nếu các lần xác thực thất bại tiếp diễn, nhật ký có thể ghi nhận một chuỗi sự kiện trong cùng khoảng thời gian. Những sự kiện này có thể xuất hiện trên cùng một kết nối hoặc trên nhiều kết nối khác nhau.

(3) Nếu đạt đến giới hạn xác thực của một kết nối, máy chủ có thể đóng kết nối theo chính sách đã đặt. Khi các yêu cầu đều bị từ chối, lần dò này kết thúc ở bước xác thực. Những bản ghi đã lưu giúp người quản trị xem xét vì sao hoạt động xác thực tăng lên trong khoảng thời gian đó.

(4) Nếu sau chuỗi thất bại xuất hiện một phiên đăng nhập thành công, người quản trị đối chiếu thời điểm, địa chỉ nguồn và tài khoản. Việc xem thêm hoạt động sau đăng nhập, chẳng hạn thay đổi cấu hình hoặc truy cập dữ liệu ngoài thói quen của người dùng, giúp đánh giá khả năng tài khoản đã bị sử dụng trái phép.

**c) Dấu hiệu nhận biết**

**Trên nhật ký máy chủ**, dấu hiệu dễ nhận thấy là một chuỗi xác thực thất bại. Tùy cấu hình ghi nhật ký, người quản trị có thể xem thời điểm, địa chỉ nguồn và tên tài khoản liên quan. Việc đối chiếu các trường này giúp xác định các sự kiện tập trung vào một tài khoản hay xuất hiện trên nhiều tài khoản. Số lần thất bại cần được xem trong bối cảnh sử dụng thực tế. Chẳng hạn, một người quản trị có thể nhập sai mật khẩu rồi đăng nhập thành công từ máy quen thuộc. Trong trường hợp đó, thời điểm và nguồn kết nối giúp giải thích chuỗi sự kiện một cách rõ ràng hơn.

**Trên lưu lượng mạng**, bộ thu có thể ghi nhận địa chỉ và cổng kết nối, thời lượng, số gói và số byte trao đổi. Chẳng hạn, khi xuất hiện nhiều kết nối ngắn đến cùng dịch vụ, người giám sát có thể lấy khoảng thời gian đó để kiểm tra nhật ký SSH. Mẫu kết nối như vậy cũng có thể xuất hiện khi các tác vụ quản trị hợp lệ diễn ra đồng thời. Kết quả từng lần xác thực nằm trong phần trao đổi được mã hóa, nên bộ thu mạng chỉ có thể dựa vào những đặc trưng quan sát được để đánh giá mức độ bất thường.

Hình 1.6 minh họa hai góc quan sát trên cùng một kết nối SSH. Ví dụ, khi máy chủ từ chối nhiều lần xác thực trong một kết nối, nhật ký có thể ghi từng lần thất bại. Bộ thu mạng lại tổng hợp các gói thành bản ghi flow theo quy tắc của nó. Do vậy, việc đọc hai nguồn dữ liệu cần dựa vào thời điểm và thông tin kết nối liên quan. Tổng số lần thất bại và số flow bị mô hình đánh dấu đo hai hiện tượng khác nhau.

<p align="center">
  <img src="reports/figures/ssh_flow_and_auth_log.png" alt="Một kết nối SSH được quan sát qua đặc trưng luồng mạng và nhật ký xác thực máy chủ" width="560">
</p>

*Hình 1.6. Hai nguồn thông tin khi giám sát một kết nối SSH.*

### 1.3.3. Một số phương pháp phòng chống SSH Brute Force

**1) Sử dụng xác thực bằng khóa công khai.** Khi chỉ cho phép đăng nhập bằng khóa, dịch vụ SSH loại bỏ đường truy cập dựa trên việc đoán mật khẩu tài khoản. Biện pháp này cần đi kèm với quản lý khóa. Mỗi người sử dụng cặp khóa của mình để đơn vị vận hành có thể thu hồi quyền truy cập của từng người khi cần. Khóa riêng cần được giữ trên thiết bị tin cậy. Nếu khóa riêng bị lộ, người quản trị phải thu hồi quyền của khóa công khai tương ứng. Trước khi tắt xác thực bằng mật khẩu, cần kiểm tra người được cấp quyền vẫn có thể đăng nhập theo phương thức mới.

**2) Áp dụng xác thực nhiều yếu tố.** Những tài khoản có quyền quản trị có thể được yêu cầu chứng minh danh tính bằng hai yếu tố thuộc các nhóm khác nhau, chẳng hạn mật khẩu kết hợp với mã dùng một lần tạo trên thiết bị xác thực. Nếu chỉ mật khẩu bị lộ, người có mật khẩu vẫn phải đáp ứng yêu cầu xác thực còn lại. Chính sách này cần có phương án khôi phục truy cập khi người dùng hợp lệ bị mất thiết bị xác thực.

**3) Giới hạn số lần thử và phạm vi truy cập.** Theo RFC 4252, máy chủ có thể áp dụng giới hạn số lần xác thực trong mỗi kết nối. Ở cấp mạng, đơn vị vận hành có thể giới hạn truy cập SSH tới các dải địa chỉ được phép hoặc yêu cầu quản trị viên đi qua mạng riêng ảo. Việc giới hạn phạm vi truy cập đặc biệt phù hợp với máy chủ chỉ do một nhóm quản trị sử dụng. Ở cấp tài khoản, chỉ nên cấp quyền quản trị cho những người cần thực hiện công việc đó để giảm phạm vi ảnh hưởng nếu một thông tin xác thực bị lộ.

**4) Giám sát nhật ký xác thực.** Đơn vị vận hành có thể theo dõi số lần xác thực thất bại và đối chiếu với lịch sử đăng nhập của tài khoản. Khi có dấu hiệu nghi vấn, có thể lưu lại nhật ký và xem xét các phiên truy cập liên quan. Một công cụ hỗ trợ như Fail2ban có thể đọc nhật ký và tạm thời chặn nguồn kết nối khi các lần xác thực thất bại đạt tiêu chí đã thiết lập. Cần cân nhắc khả năng ảnh hưởng đến truy cập hợp lệ, nhất là khi nhiều người dùng đi qua cùng một địa chỉ IP. Các hướng bảo vệ theo khóa, xác thực nhiều yếu tố và theo dõi nhật ký cũng được trình bày trong Chương 3 của đồ án tham khảo của Trần Xuân Tiến và Lê Thanh Tùng.

Khi giám sát SSH, người quản trị có thể đối chiếu thời điểm giữa các sự kiện xác thực trên máy chủ và những kết nối được bộ thu mạng ghi nhận. Mục 1.4 trình bày cách IDS thu thập và phân tích những nguồn dữ liệu này.

## 1.4. Tổng quan về hệ thống phát hiện xâm nhập


> Hệ thống phát hiện xâm nhập (Intrusion Detection System - IDS) là một hệ thống giám sát lưu thông mạng, các hoạt động khả nghi và cảnh báo cho hệ thống, nhà quản trị.

> Hệ thống IDS tương tự như chuông báo động trong các tòa nhà dùng để cảnh báo khi có trộm xâm nhập. IDS hoạt động dựa trên các quy tắc và những dữ liệu nhận dạng, nếu một hành động xảy ra khớp với một dữ liệu nhận dạng hành động tương ứng đã được định nghĩa trong quy tắc sẽ được thực thi. Nói một cách đơn giản, khi triển khai một hệ thống IDS và có một hacker đang tiến hành scan port để dò tìm các dịch vụ đang chạy thì hành động này sẽ tương ứng với quy tắc về scan port attack, do đó một hành động thích hợp sẽ được gửi đến sysadmin để có hành động thích ứng, việc cảnh báo này có thể thực hiện qua email, cuộc gọi thoại hay tin nhắn.

> Ngoài ra, IDS cao cấp hơn sẽ có các hệ thống cảnh báo có khả năng thực hiện hành động ngăn ngừa thích hợp ví dụ như sẽ cô lập địa chỉ IP đã phát động cuộc tấn công, hay tạm đóng các dịch vụ, ... Đây chính là IPS (Instruction prevention system – hệ thống ngăn ngừa sự xâm nhập trái phép). Như vậy, để IDS/ IPS có thể phát hiện các sự xâm nhập trái phép cần có cơ sở dữ liệu nhận dạng đúng, do đó cần phải cập nhật đầy đủ dữ liệu này để IDS luôn nhận biết được các hành động bất thường xảy ra.

### 1.4.1. Kiến trúc

> Kiến trúc của một hệ thống IDS cơ bản thường bao gồm 2 module chính là thu thập và phát hiện. Để bảo vệ hệ thống, các tổ chức thường kết hợp IDS với IPS (Intrusion Prevention System - Hệ thống ngăn chặn xâm nhập), một hệ thống có khả năng thực hiện các biện pháp phòng ngừa và ngăn chặn các mối đe dọa. Tuy nhiên, nhiều hệ thống IDS hiện nay đã phát triển theo hướng tích hợp với các tính năng của IPS.

> Nhìn chung mô hình cấu trúc cho các hệ IDS có dạng như sau:

<p align="center">
  <img src="reports/figures/ids_general_architecture_nguyen_duc_linh.png" alt="Kiến trúc chung của hệ thống IDS" width="560">
</p>

*Hình 1.7 Kiến trúc chung hệ thống IDS*

> Nhiệm vụ chính của hệ thống phát hiện xâm nhập là phòng chống cho một hệ thống máy tính bằng cách phát hiện các dấu hiệu tấn công. Việc phát hiện các tấn công phụ thuộc vào số lượng và kiểu hành động thích hợp. Khi một sự xâm nhập được phát hiện, IDS đưa ra các cảnh báo đến các quản trị viên hệ thống. Bước tiếp theo được thực hiện bởi các quản trị viên hoặc có thể là bản thân IDS.

### 1.4.2. Phân loại

> Có 2 phương pháp phân loại chính các hệ thống IDS.

> Theo nguồn dữ liệu, có 2 loại hệ thống phát hiện xâm nhập:

> - Hệ thống phát hiện xâm nhập mạng (NIDS – Network-based IDS)
> - Hệ thống phát hiện xâm nhập cho máy (HIDS – Host-based IDS).

> Theo phương pháp phân tích dữ liệu, có 2 kỹ thuật phát hiện được sử dụng, bao gồm:

> - Phát hiện xâm nhập dựa trên chữ ký, dấu hiệu hoặc phát hiện sự lạm dụng (Signature-based/ misuse intrusion detection)
> - Phát hiện xâm nhập dựa trên bất thường (Anomaly intrusion detection).

#### 1.4.2.1. NIDS/ HIDS

**a) NIDS**

> Hệ thống phát hiện xâm nhập mạng giám sát cổng mạng và thực hiện thu thập, phân tích lưu lượng mạng gồm các gói tin để phát hiện tấn công, xâm nhập cho cả mạng hoặc một phân đoạn mạng.

<p align="center">
  <img src="reports/figures/ids_network_deployment_nguyen_duc_linh.png" alt="Các vị trí triển khai NIDS trong mạng" width="560">
</p>

*Hình 1.8 Mô hình các NIDS được triển khai để giám sát, phát hiện xâm nhập*

> Hình 1.8 biểu diễn một sơ đồ mạng, trong đó một NIDS được triển khai để giám sát, phát hiện xâm nhập tại cổng vào hệ thống mạng từ Internet và một số NIDS được bố trí giám sát từng phân đoạn mạng.

> Một số hệ thống NIDS nối tiếng như Check Point IPS, McAfee Network Security Platform, Snort, Bro và Suricata. Trong đó, Snort là một NIDS đầy đủ dựa trên phần mềm, hỗ trợ nhiều nền tảng hệ điều hành, mã mở, miễn phí được sử dụng rộng rãi nhất.

**b) HIDS**

> Hệ thống phát hiện xâm nhập cho máy giám sát các hoạt động của một máy, thu thập và thực hiện phân tích các sự kiện xảy ra trong máy hoặc dịch vụ chạy trên máy để phát hiện tấn công, xâm nhập hoặc các hành vi lạm dụng.

> Hình 1.9 minh họa một sơ đồ mạng sử dụng kết hợp NIDS và HIDS, trong đó một NIDS được sử dụng để giám sát lưu lượng tại cổng mạng và hệ thống HIDS để giám sát các máy thông qua các IDS Agent. Các IDS Agent được cài đặt để giám sát hoạt động trên máy chủ file, máy chủ web và máy chủ DNS. Một trạm quản lý được thiết lập để thu nhập các thông tin từ các NIDS và HIDS để xử lý và đưa ra quyết định cuối cùng.

<p align="center">
  <img src="reports/figures/ids_network_host_deployment_nguyen_duc_linh.png" alt="Phối hợp NIDS và HIDS để giám sát mạng và các máy" width="560">
</p>

*Hình 1.9 Sử dụng kết hợp NIDS và HIDS để giám sát lưu lượng mạng và các máy*

> Cũng như NIDS, các HIDS cũng được phát triển và ứng dụng rộng rãi trên thực tế. Có thể kể đến các HIDS nổi tiếng như IMB QRadar, Tripwire, OSSEC, Security Onion và Wazuh. Trong đó, OSSEC là một HIDS đầy đủ dựa trên phần mềm, mã mở, miễn phí được sử dụng rộng rãi nhất.

#### 1.4.2.2. Các kỹ thuật phát hiện xâm nhập

**a) Phát hiện xâm nhập dựa trên chữ ký**

> Phát hiện xâm nhập dựa trên chữ ký trước hết cần xây dựng cơ sở dữ liệu các chữ ký, hoặc các dấu hiệu của các loại tấn công, xâm nhập đã biết. Hầu hết các chữ ký, dấu hiệu được nhận dạng và mã hóa thủ công và dạng biểu diễn thường gặp là các luật phát hiện. Bước tiếp theo là sử dụng cơ sở dữ liệu các chữ ký để giám sát các hành vi của hệ thống hoặc mạng và cảnh báo nếu phát hiện dấu hiệu, chữ ký của tấn công, xâm nhập.

<p align="center">
  <img src="reports/figures/ids_signature_detection_nguyen_duc_linh.png" alt="Lưu đồ phát hiện xâm nhập dựa trên chữ ký" width="560">
</p>

*Hình 1.10 Lưu đồ giám sát phát hiện tấn công, xâm nhập dựa trên chữ ký*

> Hình trên biểu diễn lưu đồ giám sát phát hiện tấn công, xâm nhập dựa trên chữ ký điển hình, trong đó CSDL chữ ký là cơ sở dữ liệu lưu các dấu hiệu, chữ ký của các tấn công, xâm nhập đã biết.

> Ưu điểm lớn nhất của phát hiện xâm nhập dựa trên chữ ký là có khả năng phát hiện các tấn công, xâm nhập đã biết một cách hiệu quả. Ngoài ra, phương pháp này cho tốc độ xử lý cao, đồng thời yêu cầu tài nguyên tính toán tương đối thấp. Nhờ vậy, các hệ thống phát hiện xâm nhập dựa trên chữ ký đã và đang được ứng dụng rộng rãi trong thực tế. Nhược điểm chính của phương pháp này là không có khả năng phát hiện các tấn công, xâm nhập mới hoặc các biến thể của xâm nhập đã biết, do chữ ký của chúng chưa tồn tại trong cơ sở dữ liệu chữ ký. Hơn nữa, phương pháp này cũng đòi hỏi nhiều công sức chuyên gia cho xây dựng và cập nhật cơ sở dữ liệu chữ ký, dấu hiệu của các tấn công, xâm nhập.

**b) Phát hiện xâm nhập dựa trên bất thường**

> Phát hiện xâm nhập dựa trên bất thường dựa trên giả thiết: các hành vi tấn công, xâm nhập thường có quan hệ chặt chẽ với các hành vi bất thường. Quá trình xây dựng và triển khai một hệ thống phát hiện xâm nhập dựa trên bất thường thường gồm 2 giai đoạn:

> - Huấn luyện: Trong giai đoạn huấn luyện, hồ sơ của đối tượng cần giám sát trong chế độ làm việc bình thường được xây dựng. Để thực hiện giai đoạn huấn luyện, cần giám sát đối tượng trong một khoảng thời gian đủ dài để thu thập được đầy đủ dữ liệu mô tả các hành vi của đối tượng trong điều kiện bình thường làm dữ liệu huấn luyện. Tiếp theo, thực hiện huấn luyện dữ liệu để xây dựng mô hình phát hiện, hay hồ sơ của đối tượng
> - Phát hiện: Trong giai đoạn phát hiện, thực hiện giám sát hành vi hiện tại của đối tượng và cảnh báo nếu có khác biệt rõ nét giữa hành vi hiện tại và các hành vi lưu trong hồ sơ của đối tượng.

> Có nhiều kỹ thuật xử lý, phân tích dữ liệu cho xây dựng hồ sơ của đối tượng cần giám sát đã được nghiên cứu, đề xuất cho phát hiện xâm nhập dựa trên bất thường. Mục tiêu của các kỹ thuật xử lý, phân tích dữ liệu là có thể xây dựng hồ sơ phát hiện tự động từ dữ liệu huấn luyện, cải thiện được hiệu quả phát hiện, bao gồm tăng tỷ lệ phát hiện đúng, giảm tỷ lệ phát hiện sai và giảm yêu cầu sử dụng tài nguyên tính toán. Một số kỹ thuật xử lý, phân tích dữ liệu cho phát hiện xâm nhập dựa trên bất thường có thể kể đến bao gồm: phân tích thống kê, khai phá dữ liệu, học máy và phân tích tương quan.

> Ưu điểm của phát hiện xâm nhập dựa trên bất thường là có tiềm năng phát hiện các loại tấn công, xâm nhập mới mà không yêu cầu biết trước thông tin về chúng. Tuy nhiên, phương pháp này thường có tỷ lệ cảnh báo sai tương đối cao do một số hành vi xâm nhập không tạo ra bất thường và ngược lại một hành vi bất thường nhưng không phải là xâm nhập. Điều này làm giảm khả năng ứng dụng thực tế của phát hiện xâm nhập dựa trên bất thường. Ngoài ra, phương pháp này cũng tiêu tốn nhiều tài nguyên hệ thống cho việc xây dựng hồ sơ đối tượng và phân tích hành vi hiện tại. Mặc dù vậy, đây vẫn là một hướng nghiên cứu phát hiện xâm nhập đang rất được quan tâm nhằm cải thiện tỷ lệ phát hiện, giảm tỷ lệ cảnh báo sai và giảm yêu cầu sử dụng tài nguyên tính toán, lưu trữ.

## 1.5. Kết chương

Chương 1 đã trình bày tổng quan về tấn công mạng, trong đó tập trung vào hai dạng tấn công thuộc phạm vi nghiên cứu của đồ án là DDoS và SSH Brute Force. Qua việc tìm hiểu cơ chế, dấu hiệu nhận biết và biện pháp phòng chống, chương làm rõ ảnh hưởng của DDoS đến khả năng phục vụ của hệ thống và nguy cơ truy cập trái phép khi tài khoản SSH bị dò mật khẩu. Chương cũng giới thiệu kiến trúc và cách phân loại IDS theo nguồn dữ liệu và phương pháp phát hiện.

Những nội dung trên tạo cơ sở để nhóm xác định các dấu hiệu cần theo dõi và lựa chọn dữ liệu phù hợp cho từng nhánh phát hiện của hệ thống IDS.
