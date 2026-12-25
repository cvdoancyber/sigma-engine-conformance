PY ?= .cache/venv/bin/python
OUT ?= results
CORPORA = --corpus .cache/corpora/sbousseaden_EVTX-ATTACK-SAMPLES --corpus .cache/corpora/Yamato-Security_hayabusa-sample-evtx
export PYTHONHASHSEED = 0

.PHONY: all data engines phase-a phase-b phase-c report reproduce test lint

all: data engines phase-a phase-b phase-c report

data:            ## pinned SigmaHQ, Sigma specification, EVTX corpora
	scripts/fetch_data.sh

engines:         ## build every engine at its pinned commit (writes .cache/engines.json)
	scripts/build_engines.sh

phase-a:         ## SigmaHQ regression samples
	$(PY) -m sigconf regression --out $(OUT) --converter-log .cache/converter.log

phase-b:         ## spec-derived conformance cases
	$(PY) -m sigconf suite --out $(OUT) --reproducers $(if $(filter results,$(OUT)),reproducers,$(OUT)/reproducers)

phase-c:         ## public EVTX attack corpora
	$(PY) -m sigconf corpora --out $(OUT) $(CORPORA)

report:          ## figures and README tables from results/
	$(PY) -m sigconf report

reproduce:       ## run every phase again into a scratch folder and compare with the committed results
	rm -rf .cache/reproduce && mkdir -p .cache/reproduce
	$(MAKE) phase-a phase-b phase-c OUT=.cache/reproduce
	diff -r results .cache/reproduce --exclude=reproducers
	diff -r reproducers .cache/reproduce/reproducers

test:
	python -m pytest -q

lint:
	ruff check src tests
