# IRIS Security Operations

IRIS는 Sigma 탐지 결과를 사건 단위로 묶고, AI가 관련 Windows 로그를 조사하여 보안 담당자의 판단과 대응을 지원하는 운영 플랫폼입니다.

이 저장소는 IRIS의 공개 제품 화면을 제공합니다. 보안 처리된 예시 사건을 사용해 개요, Alert 조사, 관련 로그 조회, 담당자 검토, HTML 보고서 생성 흐름을 확인할 수 있습니다.

## 주요 기능

- Sigma Alert의 사건 단위 통합 관리
- AI 판정과 Risk Score 기반 우선순위 제공
- 사건별 관련 로그 타임라인과 원본 이벤트 조회
- 담당자 처리 상태, 최종 판정, 분석 메모 관리
- 원본 Alert 주요 필드와 전체 JSON 확인
- 사건별 HTML 분석 보고서 생성

## 로컬 실행

```bash
python -m http.server 8888
```

브라우저에서 `http://127.0.0.1:8888`에 접속합니다. `file://`로 직접 열면 브라우저 보안 정책으로 인해 사건 데이터를 불러오지 못할 수 있습니다.

## 공개 화면 보안

- 실제 서버 인증정보와 연결정보 미포함
- 보안 처리된 Windows 사건 데이터 사용
- 담당자 검토 내용은 브라우저 로컬 저장소에만 보관
- 실제 Elasticsearch 및 AI 조사 서비스와 분리된 공개 제품 화면

## 촬영용 실시간 데모

일반 공개 화면은 기존과 동일하게 동작합니다. URL에 `demo=1`을 추가하면 Alert 화면에 진입한 뒤 신규 Alert 수신과 AI 조사 완료 과정을 재현할 수 있습니다.

```text
https://project-iris-labs.github.io/?demo=1
```

기본값은 Alert 화면 진입 15초 후 신규 Alert가 나타나고, 30초 동안 분석 중 상태를 거쳐 사건 보고서가 생성됩니다. 신규 Alert 행은 붉은색 점멸과 원상 복귀를 5회 반복합니다. 분석 중인 Alert를 열면 관련 로그 조회 과정을 확인할 수 있으며, 완료되면 같은 화면이 자동으로 보고서로 전환됩니다.

촬영 기준 시각을 고정하려면 KST 기준 ISO 8601 시각을 `start`에 지정합니다. 지정한 시각으로부터 15초 후 Alert가 나타나며, Alert 수신 30초 후 AI 분석 보고서가 완성됩니다. `+` 기호는 `%2B`로 입력합니다.

```text
https://project-iris-labs.github.io/?demo=1&start=2026-12-01T14:00:00%2B09:00
```

대기 시간과 분석 시간은 초 단위로 조정할 수 있습니다.

```text
https://project-iris-labs.github.io/?demo=1&delay=45&analysis=30
```

운영용 탐지·조사 코드는 [IRIS](https://github.com/Project-IRIS-Labs/IRIS) 저장소에서 관리합니다.

## 배포

`main` 브랜치의 저장소 루트를 GitHub Pages로 배포합니다.

<https://project-iris-labs.github.io>

## 라이선스

Apache License 2.0
