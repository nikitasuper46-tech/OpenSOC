DOTNET ?= dotnet
LATEX = lualatex
BIBER ?= biber
FLAGS = -interaction=nonstopmode -halt-on-error -file-line-error

.PHONY: all documents report excel survey-results check disc doc
all: documents excel

documents: report
	@set -eu; \
	build=$$(mktemp -d "$(CURDIR)/.latex-build.XXXXXX"); \
	trap 'rm -rf "$$build"' EXIT; \
	$(DOTNET) fsi --nologo --exec calculate.fsx > "$$build/results.tex"; \
	export TEXINPUTS="$$build:$${TEXINPUTS:-}"; \
	export TEXMFCACHE="$$build:$${TEXMFCACHE:-$$(kpsewhich -var-value=TEXMFCACHE)}"; \
	$(LATEX) $(FLAGS) -output-directory="$$build" defense.tex; \
	$(LATEX) $(FLAGS) -output-directory="$$build" defense.tex; \
	$(LATEX) $(FLAGS) -output-directory="$$build" survey.tex; \
	mv "$$build/survey.pdf" Survey.pdf; \
	mv "$$build/defense.pdf" Defense.pdf

report:
	@set -eu; \
	build=$$(mktemp -d "$(CURDIR)/.latex-build.XXXXXX"); \
	trap 'rm -rf "$$build"' EXIT; \
	$(DOTNET) fsi --nologo --exec calculate.fsx > "$$build/results.tex"; \
	export TEXINPUTS="$$build:$${TEXINPUTS:-}"; \
	export TEXMFCACHE="$$build:$${TEXMFCACHE:-$$(kpsewhich -var-value=TEXMFCACHE)}"; \
	export BIBINPUTS="$(CURDIR):$${BIBINPUTS:-}"; \
	$(LATEX) $(FLAGS) -output-directory="$$build" main.tex; \
	$(BIBER) --input-directory "$$build" --output-directory "$$build" main; \
	$(LATEX) $(FLAGS) -output-directory="$$build" main.tex; \
	$(LATEX) $(FLAGS) -output-directory="$$build" main.tex; \
	cp "$$build/main.bbl" "$$build/word-references.bbl"; \
	$(LATEX) $(FLAGS) -output-directory="$$build" word-references.tex; \
	$(LATEX) $(FLAGS) -output-directory="$$build" word-references.tex; \
	if grep -E 'undefined references|undefined citations|Overfull|Missing character|Please .*run Biber|Empty bibliography' "$$build/main.log" "$$build/word-references.log"; then exit 1; fi; \
	pdftotext -layout -nopgbrk -enc UTF-8 "$$build/word-references.pdf" "$$build/word-references.txt"; \
	$(DOTNET) fsi --nologo --exec word.fsx "$$build"; \
	mv "$$build/main.pdf" OpenSOC.pdf; \
	mv "$$build/OpenSOC.docx" generated_OpenSOC.docx

OFFICE ?= libreoffice
doc: generated_OpenSOC.docx
	$(OFFICE) --headless --convert-to "doc:MS Word 97" "$<"

disc:
	genisoimage -quiet -input-charset utf-8 -J -joliet-long -R -V OPENSOC -o OpenSOC.iso \
		OpenSOC.pdf generated_OpenSOC.docx generated_OpenSOC.doc Расчёты.xlsx Расчёты.dib Survey.pdf \
		main.tex front.tex preamble.sty survey.tex defense.tex references.bib bibliography.tex word-references.tex \
		Makefile word.fsx word-template.docx Model.fsx calculate.fsx export-excel.fsx \
		check.fsx verify.fsx groups.csv provenance.csv survey-template.csv Survey.fsx README.md Defense.pdf .gitignore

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

.PHONY: verify
verify: check excel
	$(DOTNET) fsi --nologo --exec verify.fsx

.PHONY: published
published:
	$(DOTNET) fsi --nologo --exec export-excel.fsx --published
	$(DOTNET) fsi --nologo --exec verify.fsx --published
