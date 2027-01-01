# Pktbite GUI

Linux용 네이티브 패킷 분석기. Pulse에서 트래픽 추세를 보고, Orbit에서 시간 구간을 선택하거나 지도에서 연결을 골라 원본 패킷을 확인한다. 기존 `pktbite` TUI는 그대로이며, GUI만 상위 디렉터리의 분석 라이브러리를 참조한다.

## 실행

릴리스 묶음을 풀었다면 `./pktbite-gui`를 실행한다. 소스에서 빌드하려면 Rust/Cargo 1.101 이상, C/C++ 빌드 도구, pkg-config, libpcap 개발 파일, Linux 데스크톱 개발 라이브러리가 필요하다. 실행에는 X11 또는 Wayland, Vulkan 드라이버, libpcap, 글꼴이 필요하다. 파일 선택기를 쓰려면 데스크톱 포털을 활성화한다. 포털이 없어도 경로 인자나 파일 드롭을 쓸 수 있다.

```sh
cd gui-mode
cargo run --locked --release --target-dir ./target -- capture.pcapng --view pulse
cargo run --locked --release --target-dir ./target -- capture.pcapng --view orbit

# 빌드한 실행 파일을 직접 쓸 때
cargo build --locked --release --target-dir ./target
./target/release/pktbite-gui
./target/release/pktbite-gui capture.pcapng --view packets --filter 'tcp.port == 443'
./target/release/pktbite-gui capture.pcap --view globe --mmdb City.mmdb --mmdb ASN.mmdb
./target/release/pktbite-gui --interface eth0 --bpf 'port 443'
```

`rustc -V`가 낮고 시스템에 더 새 Rust가 설치되어 있다면 이 디렉터리에서만 `PATH=/usr/bin:$PATH cargo build --locked --release --target-dir ./target`처럼 실행한다. GUI 설정을 위해 루트의 도구 체인을 바꿀 필요는 없다.

### Linux 배포

소스의 `gui-mode/`에서 `make dist`를 실행하면 `target/pktbite-gui-linux-<아키텍처>.tar.gz`가 생성된다. 묶음에는 실행 파일, 데스크톱 항목, 안내서, 지도 출처만 포함한다. 빌드한 시스템과 호환되는 라이브러리가 필요하다. 압축을 푼 `pktbite-gui/`에서 `./pktbite-gui`를 실행하거나, `~/.local/bin`이 데스크톱의 `PATH`에 있다면 사용자 계정에 설치한다.

```sh
install -Dm755 pktbite-gui "$HOME/.local/bin/pktbite-gui"
install -Dm644 pktbite-gui.desktop "${XDG_DATA_HOME:-$HOME/.local/share}/applications/pktbite-gui.desktop"
```

## 탐색

- **Ctrl+O** 또는 파일 드롭으로 PCAP/PCAPNG를 연다. **Ctrl+F**를 누르고 표시 필터를 입력한 뒤 Enter로 적용한다. `#42`는 프레임 번호다. 파일에서 해당 프레임이 필터에 걸리면 다음 일치 프레임, 이후에 없으면 마지막 일치 프레임으로 이동한다. 라이브에서는 보관 중인 결과로만 이동한다.
- **Ctrl+1~8**은 Pulse → World map → Globe → Wiremap → Flow graph → Heatmap → Packets → Orbit 순서다. **Alt+Left**로 이전 보기·필터·선택·카메라로 돌아간다. 표시 필터를 바꿔도 클릭으로 추가한 범위는 유지된다. `Remove scope`는 그 범위만 제거하고 `Clear`는 표시 필터도 지운다.
- **Pulse**가 기본 대시보드다. `--view dashboard`도 같은 화면을 연다. `1m / 5m / 15m / 1h`로 관측 범위를 바꾸고 `Flat / Ridges`로 전체 트래픽과 상위 30개 연결을 전환한다. 파형에 마우스를 올리면 시간별 값, 클릭하면 해당 조건의 패킷이 열린다. 좌우 어느 쪽으로든 드래그해 시간으로 좁힌다. 필터 없는 라이브 캡처에서는 최근 1초의 처리량과 PPS를, 나머지는 표시 범위의 초당 평균을 표시한다. `—`는 측정값이 없다는 뜻이다. `Traffic mix`에서 서비스와 프로토콜을 전환하고 항목을 눌러 해당 패킷을 연다.
- **Signals**는 직전 최대 12칸 중 표본이 있는 3칸 이상을 기준으로 중앙값의 3배에 이른 처리량 또는 같은 세션의 최대 RTT, 한 칸에서 재전송 3건 이상, 관측 범위에서 새로 등장한 주소를 표시한다. `Inspect`는 해당 시각과 기여 연결·주소·재전송 조건을 함께 적용한다. 직전 동일 길이의 구간까지 관측했다면 `Compare`에서 이전 수치와 패킷을 확인할 수 있다.
- **Orbit**은 마지막 60초를 UTC 초침 방향으로 그린다. 송수신 바이트와 재전송 횟수는 서로 다른 링이다. 방향을 모르면 송수신을 추정하지 않고 `Unknown direction`으로 표시한다. 마우스를 올려 해당 초를 읽거나, 59초와 0초를 가로질러 양방향으로 드래그한다. `Zoom range`는 선택한 구간만 확대하며 `Reset` 또는 `Esc`로 돌아간다. 선택 전에는 트래픽이 가장 많은 연속 5초를 강조한다. 오른쪽에서 주요 IP·프로토콜·서비스·세션 수와 직전 1분 대비 처리량을 확인한다. `Investigate burst`는 선택한 초의 원본을 연다. 재생 중에는 같은 초라도 아직 재생하지 않은 프레임을 제외한다.
- **Globe**에서 **Ctrl+, → Appearance → Globe style**의 미리보기를 눌러 Atlas(기본)·Classic·Wireframe·Minimal을 전환한다. 선택과 카메라는 유지된다. 오른쪽 패널은 현재 페이지에서 선택한 방향의 전송량·RTT·추세·주요 서비스와 세션 목록을 보여준다. 아래의 개별 세션 이력은 Pulse 범위의 양방향 합계다. `Globe packet list`로 하단 목록을 켤 수 있다.
- **World map / Globe / Wiremap**에서 휠로 확대하고 드래그나 방향키로 이동한다. 지구본에서는 기본 동작이 회전이며 **Shift**를 누르면 평행 이동한다. 100%를 넘겨 확대할수록 이동·회전 감도가 부드럽게 낮아지고 `Fit`으로 기본 감도로 돌아온다. 와이어맵에서 노드를 직접 드래그하면 배율과 관계없이 포인터를 따라가며 위치가 고정된다.
- 지도를 클릭한 뒤 **N**은 보이는 노드, **E**는 보이는 통신선을 순회한다. **Shift**를 함께 누르면 역순이다. `Open session`은 선택한 패킷의 세션을 연다. 통신선을 직접 선택하면 해당 선의 대표 패킷을 사용한다. Globe의 `Top regions`는 지도 위쪽에 지역별 전송량을 펼친다. 통신선은 관측한 연결이며 물리 배선이나 라우팅 경로가 아니다.
- 통신선의 화살표는 각 방향의 트래픽을 묶어 보여준다. 새 패킷이 들어와도 이동 중인 화살표는 목적지까지 간 뒤 잔광이 사라진다. 추가 트래픽이 없으면 선만 남고, 움직임 줄이기를 켜면 고정 화살표로 방향을 표시한다.
- **Flow graph**에서 바이트와 패킷 수를 전환한다. 주소나 프로토콜로 좁히거나 띠를 클릭해 해당 방향의 패킷을 연다. `5 min`·`1 h`·`24 h`로 좁힌 뒤 항목을 열면 그때 보던 시간 범위도 함께 적용된다.
- **Heatmap**은 서비스별 활동과 급증을 표시한다. 구간을 드래그하고 `Open packets`를 누르면 선택한 시간·방향·프로토콜·서비스에 맞는 패킷만 열린다. 급증 이벤트를 누르면 해당 서비스로 좁힌다. 서비스명은 디코딩 결과 또는 알려진 포트에 따른 분류다.
- **Packets**에서 프레임을 고르고 필드나 Hex/ASCII를 누르면 대응 범위가 함께 선택된다. TCP/UDP `Follow`는 표시 필터로 제외된 같은 세션의 데이터도 포함한다. **Esc**로 스트림을 닫는다. **Ctrl+D**로 패킷 창을 분리하거나 다시 붙인다.
- 하단 시간축은 파일 전체 또는 라이브 보관 범위의 UTC 시각이다. 클릭은 이동, 드래그는 구간 필터다. 파일에서 **Ctrl+P**로 선택한 프레임부터 재생·일시정지한다. 속도를 바꾸거나 재개해도 패킷 사이에서 경과한 시간은 유지된다. 일시정지 중 다른 프레임을 선택하면 그 프레임부터 재생한다. `Start`는 첫 페이지로 돌아가 전체 페이지를 다시 표시한다. 시간 정보가 없는 프레임은 시간 그래프에 넣지 않는다.
- `Ctrl`+`+` 또는 `Ctrl`+`=`로 전체 글꼴을 키우고 `Ctrl`+`-`로 줄인다. 분리한 패킷 창에도 함께 적용된다. 다음 실행에도 유지하려면 설정에서 `Save layout and start view`를 누른다. 지도에서 `Ctrl` 없이 `+`·`-`를 누르면 지도 배율만 바뀐다.
- 확대했을 때 한 화면에 들어오지 않는 패널은 휠로 아래까지 볼 수 있다. 차트나 패킷 목록을 좌우로 이동하려면 **Shift+휠** 또는 가로 스크롤을 사용한다.
- **Ctrl+B**로 탐색 항목의 이름을 표시하거나 숨긴다. **Ctrl+,**에서 `Save layout and start view`를 누르면 지구본 스타일, Pulse 표시 방식과 시간 범위, 움직임, 패널, 글꼴, 시작 화면이 `$XDG_CONFIG_HOME/pktbite-gui/layout.json`(기본 `~/.config/pktbite-gui/layout.json`)에 저장된다. 캡처·필터·위치 DB 경로는 저장하지 않는다.

## 캡처와 데이터 범위

`Capture`에서 인터페이스와 선택적인 libpcap BPF를 지정한다. 권한이 있는 환경에서만 사용하고 GUI 전체를 root로 실행하거나 실행 파일에 영구 캡처 권한을 주지 않는다. 권한이 없으면 별도로 캡처한 파일을 연다. **Freeze**는 표시만 멈춘다. 수집은 계속되며 **Resume**은 최신 보관 범위로 돌아간다. **Stop**과 정상 종료는 분석 큐를 비운다. 치명적인 오류로 복구 가능한 프레임이 남으면 다른 소스로 바꾸기 전에 복구 파일을 저장한다.

- 라이브는 디스크에 상시 녹화하지 않는다. 최근 10,000프레임 범위에서 검색·분석하며 오래된 프레임은 밀려난다. 커널 드롭률은 Linux libpcap의 `ps_drop / ps_recv`이며 수신 표본이 없으면 표시하지 않는다. NIC 드롭, 엔진이 버린 프레임, 분석 지연은 별도 수치다.
- 지리 화면은 전송량과 선택·고정 상태에 따라 최대 180개 노드와 280개 연결을 그린다. 생략한 수는 하단에 표시한다. 확대 시 지역 → 도시 → 개별 주소 순으로 묶음이 나뉘며 정보가 없으면 더 넓은 지역을 쓴다.
- 파일 필터와 프레임 검색은 파일 전체에 적용한다. 지도·흐름도·히트맵과 패킷 목록은 현재 페이지를 기준으로 한다. 한 페이지는 최대 4,096프레임 또는 캡처 데이터 32 MiB 기준이며 `Prev`/`Next`로 이동한다. 하단 `View`는 일치 목록에서 현재 표시한 범위다. 인덱싱 중 총계는 계속 바뀔 수 있다.
- Pulse와 Orbit은 페이지와 별도로 시각이 있는 패킷을 초 단위로 집계한다. 최근 1시간과 직전 1시간 비교용 통계만 유지한다. 파일은 필터에 일치한 마지막 시각까지, 재생 중에는 재생 위치까지, 라이브는 현재 시각까지 표시한다. 시간 정보가 없으면 파형·링에서 제외한다. RTT 표본의 종류가 많을 때 p95는 근삿값이다.
- `Partial`은 빠른 유입으로 관측이 누락됐거나 한 초에 연결이 너무 많아 일부 연결 상세가 생략됐음을 뜻한다. 연결 수 한도에 걸려도 관측한 패킷·바이트·서비스 총계는 유지한다. 라이브 필터를 새로 적용하면 그 시점에 남은 원본부터 다시 집계한다. `Expired`는 과거 통계는 남았지만 해당 원본은 보관 범위를 벗어났다는 뜻이다. 일부만 남으면 남은 패킷만 연다.
- 지도와 지구본은 별도 설정 없이 공인 IP를 [Natural Earth](assets/NATURAL-EARTH-LICENSE.txt)의 국가·지역 대표 지점에 표시한다. 사설·예약·미확인 주소는 왼쪽 `OFF MAP`에 둔다. 현재 범위에 위치를 표시할 수 있는 주소가 하나도 없으면 실제 지도를 대신해 인터페이스별 논리 연결을 표시한다.
- `Settings → Load MMDB` 또는 `--mmdb`로 지정한 City/Country DB를 우선 조회하고 위치가 없으면 내장 DB를 쓴다. ASN DB도 추가할 수 있다. 주소와 패킷은 외부로 보내지 않는다. 위치는 추정값이며 실제 장비나 경유지의 위치를 보장하지 않는다.
- 내장 데이터: [IP Geolocation by DB-IP](https://db-ip.com/) · [IP to Country Lite, 2026-12](https://download.db-ip.com/free/dbip-country-lite-2026-12.mmdb.gz), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). 압축만 해제한 원본 MMDB를 실행 파일에 포함하며 자동으로 갱신하지 않는다.

## 빌드 경계와 검증

`gui-mode/Cargo.toml`은 독립 `[workspace]`다. GUI의 의존성·잠금 파일·지도·산출물은 이 디렉터리에만 둔다. 루트에 기능, 멤버, 빌드 훅을 추가하지 않는다. 루트 명령은 기존대로 `cargo build --locked`다. GUI 검증은 이 디렉터리에서 `cargo fmt --check`와 `cargo test --locked --target-dir ./target`으로 실행한다. 격리 검증은 루트 `Cargo.toml`, `Cargo.lock`과 루트의 `cargo tree --locked --workspace --target all -e all` 출력을 GUI 작업 전후로 비교한다.

[GPUI Linux](https://docs.rs/crate/gpui_platform_linux/0.3.0/source/src/)의 [wgpu 렌더러](https://docs.rs/crate/gpui_renderer_wgpu/0.3.0/source/src/wgpu_renderer.rs)가 하나의 창 장면을 합성한다. 지도와 구면 투영은 GPUI 캔버스에 그린다. 별도 스왑체인, GPU 프레임 읽기·재업로드, 온라인 지도 타일은 사용하지 않는다.
