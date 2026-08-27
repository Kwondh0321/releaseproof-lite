# ReleaseProof Lite

한국어 | [English](README.en.md) | [변경 기록 / Changelog](CHANGELOG.md)

ReleaseProof Lite는 릴리스 체크섬을 만들고 산출물을 SBOM 및 SLSA 형태의 출처 증거와 대조하는 가벼운 공급망 검증 도구입니다.

## 설치 및 사용

```bash
git clone https://github.com/Kwondh0321/releaseproof-lite.git
cd releaseproof-lite
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
python -m pip install .
releaseproof generate ./dist --output releaseproof.json
releaseproof verify releaseproof.json --root ./dist
releaseproof verify releaseproof.json --root ./dist \
  --sbom sbom.spdx.json --require-sbom \
  --provenance provenance.json --require-provenance
```

## 검사 항목

- 산출물 경로가 릴리스 루트 밖으로 벗어나지 않는지
- 파일이 존재하고 기록된 SHA-256과 일치하는지
- SBOM이 각 산출물 이름 또는 다이제스트를 포함하는지
- Provenance subject의 SHA-256이 일치하는지
- 필수 증거가 제공됐는지

Lite 버전은 증거 구조와 다이제스트 관계를 검사합니다. Sigstore 인증서, 투명성 로그, 전체 SPDX/CycloneDX 스키마 검증은 전용 도구를 함께 사용해야 합니다.

## 개발

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
```

## 라이선스

MIT
