DOTNET ?= dotnet
LATEX = lualatex
FLAGS = -interaction=nonstopmode -halt-on-error -file-line-error

.PHONY: all documents excel survey-results check
all: documents excel

documents:
	@set -eu; \
	build=$$(mktemp -d "$(CURDIR)/.latex-build.XXXXXX"); \
	trap 'rm -rf "$$build"' EXIT; \
	$(DOTNET) fsi --nologo --exec calculate.fsx > "$$build/results.tex"; \
	export TEXINPUTS="$$build:$${TEXINPUTS:-}"; \
	export TEXMFCACHE="$$build:$${TEXMFCACHE:-$$(kpsewhich -var-value=TEXMFCACHE)}"; \
	$(LATEX) $(FLAGS) -output-directory="$$build" main.tex; \
	$(LATEX) $(FLAGS) -output-directory="$$build" main.tex; \
	$(LATEX) $(FLAGS) -output-directory="$$build" main.tex; \
	$(LATEX) $(FLAGS) -output-directory="$$build" defense.tex; \
	$(LATEX) $(FLAGS) -output-directory="$$build" defense.tex; \
	$(LATEX) $(FLAGS) -output-directory="$$build" survey.tex; \
	mv "$$build/survey.pdf" Survey.pdf; \
	mv "$$build/main.pdf" OpenSOC.pdf; \
	mv "$$build/defense.pdf" Defense.pdf

.PHONY: survey
survey:
	@set -eu; \
	build=$$(mktemp -d "$(CURDIR)/.latex-build.XXXXXX"); \
	trap 'rm -rf "$$build"' EXIT; \
	export TEXMFCACHE="$$build:$${TEXMFCACHE:-$$(kpsewhich -var-value=TEXMFCACHE)}"; \
	$(LATEX) $(FLAGS) -output-directory="$$build" survey.tex; \
	$(LATEX) $(FLAGS) -output-directory="$$build" survey.tex; \
	mv "$$build/survey.pdf" Survey.pdf

excel:
	$(DOTNET) fsi --nologo --exec export-excel.fsx

RESPONSES ?= responses.csv
survey-results:
	OPENSOC_SURVEY="$(RESPONSES)" $(DOTNET) fsi --nologo --exec export-excel.fsx Опрос.xlsx

check:
	$(DOTNET) fsi --nologo --exec check.fsx
