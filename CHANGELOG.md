# 변경 기록 / Changelog

이 프로젝트는 [Keep a Changelog](https://keepachangelog.com/)의 구조와 [Semantic Versioning](https://semver.org/) 원칙을 따릅니다.

## [Unreleased]

### 한국어

- 존재하지 않거나 비어 있거나 심볼릭 링크인 릴리스 디렉터리를 거부합니다.
- 중복 항목, 잘못된 SHA-256, 누락·불일치 크기와 실제 다이제스트 불일치를 모두 검증합니다.
- 출력 실패를 숨기지 않고 명확한 비정상 종료로 전달합니다.
- 체크섬 무결성과 게시자 서명 신뢰의 차이를 문서화했습니다.

### English

- Rejects missing, empty, or symlinked release directories.
- Validates duplicate entries, SHA-256 syntax, missing or mismatched sizes, and actual digest mismatches.
- Propagates output failures as explicit non-zero exits.
- Documents the boundary between checksum integrity and publisher signature trust.

### 검증 / Validation

- 4 regression tests, Ruff checks, clean wheel build and install, generate/verify smoke test, empty-release failure, and GitHub Actions.

[Unreleased]: https://github.com/Kwondh0321/releaseproof-lite/compare/v0.1.0...HEAD
