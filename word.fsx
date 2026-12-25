// Сборка редактируемой записки из LaTeX, результатов F# и библиографии biblatex-gost.
open System
open System.IO
open System.IO.Compression
open System.Xml.Linq
open System.Text.RegularExpressions
open System.Diagnostics
open System.Collections.Generic

let build = Path.GetFullPath fsi.CommandLineArgs[1]
let file name = Path.Combine(build,name)
let read name = File.ReadAllText(name).Replace("\r\n","\n")
let source,front = read "main.tex", read "front.tex"
let aux,results,bbl = read (file "main.aux"),read (file "results.tex"),read (file "main.bbl")
let group (m:Match) (i:int) = m.Groups[i].Value
let matches pattern (s:string) = Regex.Matches(s,pattern,RegexOptions.Singleline) |> Seq.cast<Match>
let replace (pattern:string) (by:string) (s:string) = Regex.Replace(s,pattern,by)
let sub pattern by (s:string) = Regex.Replace(s,pattern,MatchEvaluator by)
let trim (s:string) = Regex.Replace(s.Trim(),@"\s+"," ")
let between (a:string) (b:string) (s:string) =
    let i = s.IndexOf(a,StringComparison.Ordinal)
    let j = s.IndexOf(b,i+a.Length,StringComparison.Ordinal)
    if i<0 || j<0 then failwith $"Не найден блок {a} … {b}"
    s[i+a.Length..j-1]
let pairs pattern s = matches pattern s |> Seq.map (fun m -> group m 1, group m 2) |> dict
let refs = pairs @"\\newlabel\{([^}]+)\}\{\{([^}]*)\}" aux
// ОС ТУСУР 4.10.4. Сортировка sorting=none сохраняет порядок первых ссылок.
let citeOrder =
    matches @"\\abx@aux@cite\{0\}\{([^}]+)\}" aux
    |> Seq.map (fun m -> group m 1) |> Seq.distinct |> Seq.toArray
let cites = citeOrder |> Array.mapi (fun i key -> key, string (i+1)) |> dict
let constants = pairs @"(?m)\\(?:re)?newcommand\{\\(\w+)\}\{([^\n]+)\}$" (read "preamble.sty"+"\n"+front+"\n"+source+"\n"+results)
let data = pairs @"\\newcommand\{\\(\w+Rows)\}\{%(.*?)\n\}" results
let expand (m:Match) = constants[group m 1]
let raw = (between @"\input{front.tex}" @"\end{document}" source).Replace(@"\widegrid",@"\grid")
// Пункт 4.11.2 ОС ТУСУР. Проверяем буквы и порядок первых ссылок до сборки Word.
let appendixLinks = @"\\hyperref\[app:(\w+)\]\{(.)\}"
let appendices =
    matches @"\\reportappendix(?:\[.*?\])?\{(.)\}\{[^}]+\}\\label\{app:(\w+)\}" raw
    |> Seq.map (fun m -> group m 2,group m 1) |> Seq.toList
let firstMentions =
    matches appendixLinks raw |> Seq.map (fun m -> group m 1,group m 2) |> Seq.distinct |> Seq.toList
if appendices<>firstMentions then failwith "Проверьте обозначения приложений и порядок ссылок на них"
let pageHeads = matches @"\\clearpage\s*\\subsection\{([^}]+)\}" raw |> Seq.map (fun m -> group m 1) |> Set.ofSeq
let citation m =
    let keys = (group m 2).Split(',',StringSplitOptions.TrimEntries) |> Array.map (fun k -> cites[k])
    let suffix = if group m 1="" then "" else ", "+group m 1
    "["+String.concat ", " keys+suffix+"]"
let body =
    (replace @"\\clearpage\s*(?=[А-ЯЁ])" "\n\nPAGESTART " raw).Replace("%\n","").Replace(@"\clearpage","").Replace(@"\pageref*{LastPage}","NUMPAGES")
    |> replace @"\\(?:begin|end)\{otherlanguage\}(?:\{english\})?|\\label\{(?:sec|app|eq):\w+\}" ""
    |> sub @"\\eqref\{(.*?)\}" (fun m -> "("+refs[group m 1]+")")
    |> sub @"\\ref\{(.*?)\}" (fun m -> refs[group m 1])
    |> sub @"\\cite(?:\[(.*?)\])?\{(.*?)\}" citation
    |> sub @"\\(KendallValue|LimitCoverage|LimitStorage|Expected|Advantage|ConcessionCutoff)\b" expand
type Block =
    | Heading of string * int * string
    | Paragraph of string
    | Bibliography of string
    | Equation of string * string
    | Notation of string * string
    | Table of string * string * (string*int)[][]
    | Figure of string * int
    | Contents
    | DiscEnvelope
let blocks = ResizeArray<Block>()
let headings = ResizeArray<string*int*string>()
let plots = ResizeArray<string>()
let heading title level display =
    let id = "toc"+string headings.Count
    headings.Add(title,level,id)
    blocks.Add(Heading(display,level,id))
let chapter title = heading title 1 title
let table title key (lines:string[]) =
    let rows =
        lines |> Array.filter (String.IsNullOrWhiteSpace >> not) |> Array.map (fun line ->
            line.Split('&') |> Array.map (fun s ->
                let m = Regex.Match(s.Trim(),@"^\\multicolumn\{(\d+)\}\{.*?\}\{(.*)\}$")
                if m.Success then group m 2,int (group m 1) else s.Trim(),1))
    if (rows |> Array.map (Array.sumBy snd) |> Array.distinct).Length<>1 then failwith $"Разное число столбцов в {key}"
    blocks.Add(Table("Таблица "+refs[key]+" – "+title,key,rows))
let bibliography () =
    chapter "Список использованных источников"
    // Export из word-references.tex содержит одну строку на источник.
    // Проверяем номера и ключи, а адреса ссылок берём непосредственно у Biber.
    let fields = pairs @"\\entry\{([^}]+)\}(.*?)\\endentry" bbl
    let lines = File.ReadAllLines(file "word-references.txt") |> Array.filter (String.IsNullOrWhiteSpace >> not)
    if lines.Length<>citeOrder.Length || fields.Count<>lines.Length || lines.Length=0 then
        failwith "Число записей Biber, ссылок в тексте и строк библиографии Word должно совпадать"
    for i,line in Array.indexed lines do
        let key = citeOrder[i]
        let prefix = cites[key]+":"+key+" "
        let row = trim line
        if not (row.StartsWith(prefix,StringComparison.Ordinal)) then
            failwith $"Нарушена нумерация или порядок источников у {key}"
        let mutable entry = row[prefix.Length..]
        for link in matches @"\\verb\{(url|doi)\}\s*\\verb ([^\n]+)" fields[key] do
            let address = group link 2
            if not (entry.Contains address) then failwith $"В библиографии искажён адрес источника {key}"
            if group link 1="url" then
                let date = Regex.Match(entry,@"\(дата обращения: ([^)]+)\)")
                let valid,_ = DateTime.TryParseExact(group date 1, "dd.MM.yyyy",
                                                    Globalization.CultureInfo.InvariantCulture, Globalization.DateTimeStyles.None)
                if not valid then failwith $"Проверьте дату обращения к источнику {key}"
                entry <- entry.Replace(address,@"\url{"+address+"}")
            else
                entry <- entry.Replace(address,@"\href{https://doi.org/"+address+"}{"+address+"}")
        blocks.Add(Bibliography(cites[key]+". "+entry.Replace(" URL: "," URL:\u00a0")))
let parse () =
    let pattern =
        @"\\begin\{(reportplot|reporttable|formulanotation|equation|align)\}.*?\\end\{\1\}"+
        @"|\\grid\{.*?\}\{\\\w+Rows\}|\\(?:section\*|subsection|chapterheading|structuralheading)\{[^}]+\}"+
        @"|\\reportappendix(?:\[.*?\])?\{.\}\{[^}]+\}|\\discenvelope|\\tableofcontents|\\printbibliography"
    let paragraphs s =
        for line in Regex.Split(s,@"\n\s*\n") do
            if not (String.IsNullOrWhiteSpace line) then blocks.Add(Paragraph(trim line))
    let mutable ch,subsection,equation,start = 0,0,0,0
    for m in matches pattern body do
        paragraphs body[start..m.Index-1]
        start <- m.Index+m.Length
        let t = m.Value
        let title () = between "{" "}" t
        let fields pattern =
            let a = Regex.Match(t,pattern,RegexOptions.Singleline)
            if not a.Success then failwith t
            group a
        match group m 1 with
        | "reporttable" ->
            let g = fields @"\\captionof\{table\}\{(.+?)\}\\label\{(.+?)\}"
            let ls = between @"\reportheaderline" @"\end{tabular" t |> sub @"\\(\w+Rows)\b" (fun x -> data[group x 1])
            table (g 1) (g 2) (ls.Replace(@"\hline","").Replace(@"\reportheaderline","").Replace("%","").Split(@"\\"))
        | "reportplot" ->
            let g = fields @"\\begin\{reportplot\}\{(.+?)\}\{(.+?)\}"
            plots.Add(@"\begin{tikzpicture}"+between @"\begin{tikzpicture}" @"\end{reportplot}" t)
            blocks.Add(Figure("Рисунок "+refs[g 2]+" – "+g 1,plots.Count))
        | "formulanotation" ->
            for x in matches @"\\item\[(.*?)\] ([^\n]*)" t do blocks.Add(Notation(group x 2,group x 1))
        | "equation" | "align" ->
            for line in (between "}" @"\end{" t).Split(@"\\") do
                equation <- equation+1
                blocks.Add(Equation(@"\("+trim (line.Replace("&",""))+ @"\)",$"({ch}.{equation})"))
        | _ when t.StartsWith(@"\section*") -> blocks.Add(Heading(title(),1,""))
        | _ when t.StartsWith(@"\chapterheading") ->
            ch <- ch+1
            subsection <- 0
            equation <- 0
            chapter (string ch+" "+((title()).ToUpperInvariant()))
        | _ when t.StartsWith(@"\subsection") ->
            subsection <- subsection+1
            let name = $"{ch}.{subsection} " + (title())
            heading name 2 name
        | _ when t.StartsWith(@"\structuralheading") -> chapter (title())
        | _ when t.StartsWith(@"\reportappendix") ->
            let g = fields @"\\reportappendix(?:\[(.*?)\])?\{(.)\}\{(.*?)\}"
            let tag = if g 1="" then "справочное" else g 1
            let parts = ["Приложение "+g 2;"("+tag+")";g 3]
            heading (String.concat " " parts) 1 (String.concat "\n" parts)
        | _ when t.StartsWith(@"\tableofcontents") -> blocks.Add Contents
        | _ when t= @"\discenvelope" -> blocks.Add DiscEnvelope
        | _ when t= @"\printbibliography" -> bibliography()
        | _ ->
            let g = fields @"\\grid\{(.+?)\}\{(.+?)\}\{\d+\}\s*\{(.*?)\}\{\\(\w+Rows)\}"
            let header = sub @"\\(six|seven|four)\b" expand (g 3)
            table (g 1) (g 2) (Array.append [|header|] (data[g 4].Replace(@"\\ \hline%","").Split('\n')))
    paragraphs body[start..]
    if plots.Count<>2 || cites.Count<>(blocks |> Seq.filter (function Bibliography _ -> true | _ -> false) |> Seq.length) then
        failwith "Проверьте библиографию и рисунки"
parse()
let run cmd args =
    let info = ProcessStartInfo(cmd,UseShellExecute=false,RedirectStandardOutput=true)
    for arg in args do info.ArgumentList.Add arg
    use p = Process.Start info
    let log = p.StandardOutput.ReadToEnd()
    p.WaitForExit()
    if p.ExitCode<>0 then failwith (cmd+"\n"+log[max 0 (log.Length-1600)..])
let pages =
    matches @"\\contentsline [^\n]*?\}\{(\d+)\}\{(?:section|subsection)" (read (file "main.toc"))
    |> Seq.map (fun m -> int (group m 1)) |> Seq.toArray
// В контрольной печати Word список источников занимает дополнительную страницу.
let total = 1+int (group (Regex.Match(aux,@"\\newlabel\{LastPage\}\{\{.*?\}\{(\d+)\}")) 1)
if pages.Length<>headings.Count then failwith "Проверьте оглавление"
let xml (zip:ZipArchive) name =
    use input = zip.GetEntry(name).Open()
    XElement.Load(input,LoadOptions.PreserveWhitespace)
let w = XNamespace.Get "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
let rel = XNamespace.Get "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
let math = XNamespace.Get "http://schemas.openxmlformats.org/officeDocument/2006/math"
let equations =
    let values = seq {
        for b in blocks do
            match b with
            | Table(_,_,rows) -> for row in rows do for value,_ in row do yield value
            | Heading(t,_,_) | Paragraph t | Bibliography t | Equation(t,_) | Notation(t,_) | Figure(t,_) -> yield t
            | Contents | DiscEnvelope -> () }
    let keys = values |> Seq.collect (matches @"\\\((.*?)\\\)") |> Seq.map (fun m -> group m 1) |> Seq.distinct |> Seq.toArray
    let latex = keys |> Array.map (fun k -> @"\("+k+ @"\)") |> String.concat "\n\n" |> replace @"\\bar ([RB])" @"\overline{$1}"
    File.WriteAllText(file "math.tex",latex)
    run "pandoc" ["-f";"latex";"-t";"docx";"-o";file "math.docx";file "math.tex"]
    use zip = ZipFile.OpenRead(file "math.docx")
    let nodes = (xml zip "word/document.xml").Descendants(math+"oMath") |> Seq.toArray
    if nodes.Length<>keys.Length then failwith $"Формул {keys.Length}, преобразовано в Word {nodes.Length}"
    Array.zip keys nodes |> dict
let renderPlots () =
    let top = source[..source.IndexOf(@"\begin{document}")-1].Replace(@"\input{bibliography.tex}","")
    let figures = plots |> Seq.map (fun t -> "\\begin{preview}\n"+t+"\\end{preview}\n") |> String.concat "\n"
    File.WriteAllText(file "plots.tex",top+ @"\usepackage[active,tightpage]{preview}
\setlength{\PreviewBorder}{2bp}
\begin{document}
\singlespacing
"+figures+ @"\end{document}")
    run "lualatex" ["-halt-on-error";"-interaction=nonstopmode";"-output-directory="+build;file "plots.tex"]
    run "pdftoppm" ["-r";"320";"-png";file "plots.pdf";file "plot"]
renderPlots()

// В шаблоне сохранены стили, параметры страницы и нижний колонтитул.
let element (ns:XNamespace) tag (items:obj list) = XElement(ns+tag,List.toArray items)
let node tag items = element w tag items
let prop tag v = XAttribute(w+tag,v)
let value tag v = node tag [prop "val" v]
let mm n = int (round (float n*1440./25.4))
let paraText s = node "t" [XAttribute(XNamespace.Xml+"space","preserve");s]
let runText s = node "r" [paraText s]
let add (p:XElement) (x:XElement) = p.Add x
let links = ResizeArray<XElement>()
let register kind target =
    let id = $"ref{links.Count+1}"
    let r = XNamespace.Get "http://schemas.openxmlformats.org/package/2006/relationships"
    let attr name v = XAttribute(XName.Get name,v)
    let link = element r "Relationship" [attr "Id" id;attr "Type" (rel.NamespaceName+"/"+kind);attr "Target" target]
    if kind="hyperlink" then link.Add(attr "TargetMode" "External")
    links.Add link
    id
let field p instr cached =
    let mark label = add p (node "r" [node "fldChar" [prop "fldCharType" label]])
    mark "begin"
    add p (node "r" [node "instrText" [XAttribute(XNamespace.Xml+"space","preserve");" "+instr+" "]])
    mark "separate"
    add p (runText (string cached))
    mark "end"
let plain (t:string) =
    t.Replace(@"\ "," ").Replace("~","\u00a0").Replace(@"\#","#").Replace(@"\%","%").Replace(@"\,","\u202f").Replace("---","—")
let rich p (text:string) size bold =
    let write (parent:XElement) useBold txt =
        let s = plain txt
        if s.IndexOfAny([|'\\';'{';'}'|])>=0 then failwith ("Необработанная команда LaTeX в "+s)
        if s.Length>0 then
            let link = parent.Name = w+"hyperlink"
            let props = node "rPr" [if useBold then yield node "b" []
                                    if link then yield value "color" "000000"
                                    yield value "sz" (2*size)
                                    if link then yield value "u" "none"]
            let r = node "r" [props]
            for part in Regex.Split(s,"(\n|\t)") do
                if part="\n" then add r (node "br" [])
                elif part="\t" then add r (node "tab" [])
                elif part<>"" then add r (paraText part)
            add parent r
    let mutable pos = 0
    let tokens = @"\\\((.*?)\\\)|\\textbf\{(.*?)\}|\\url\{(.*?)\}|\\href\{(.*?)\}\{(.*?)\}|NUMPAGES|" + appendixLinks
    for m in matches tokens text do
        write p bold text[pos..m.Index-1]
        let g = group m
        if m.Groups[1].Success then add p (XElement(equations[g 1]))
        elif m.Groups[2].Success then write p true (g 2)
        elif m.Value="NUMPAGES" then field p "NUMPAGES" total
        elif m.Groups[6].Success then
            let prefix = "Приложение " + g 7 + " "
            let _,_,anchor = headings |> Seq.find (fun (t,_,_) -> t.StartsWith prefix)
            let h = node "hyperlink" [prop "anchor" anchor]
            write h false (g 7)
            add p h
        else
            let url,caption = if g 3<>"" then g 3,g 3 else g 4,g 5
            let h = node "hyperlink" [XAttribute(rel+"id",register "hyperlink" url)]
            write h false caption
            add p h
        pos <- m.Index+m.Length
    write p bold text[pos..]
type Format =
    { Align:string; First:float; Left:float; Before:int; After:int; Line:int; Size:int
      Keep:bool; Together:bool; New:bool; Bold:bool; Style:string; Tabs:(string*float*string) list }
let normal =
    { Align="both";First=12.5;Left=0.;Before=0;After=0;Line=360;Size=14
      Keep=false;Together=false;New=false;Bold=false;Style="";Tabs=[] }
let center = {normal with First=0.; Align="center"; Line=240}
let left = {center with Align="left"}
let paragraph fmt txt =
    let props = node "pPr" []
    if fmt.Style<>"" then add props (value "pStyle" fmt.Style)
    add props (value "keepNext" (int (Convert.ToByte fmt.Keep)))
    if fmt.Together then add props (node "keepLines" [])
    add props (value "pageBreakBefore" (Convert.ToInt32 fmt.New))
    add props (value "widowControl" (if fmt.Size=12 then 0 else 1))
    if fmt.Tabs<>[] then
        add props (node "tabs" [for kind,pos,leader in fmt.Tabs -> node "tab" [prop "val" kind;prop "pos" (mm pos);prop "leader" leader]])
    add props (node "spacing" [prop "before" (20*fmt.Before); prop "after" (20*fmt.After);prop "line" fmt.Line;prop "lineRule" "auto"])
    let first = if fmt.First<0. then "hanging" else "firstLine"
    add props (node "ind" [prop "left" (mm fmt.Left);prop first (mm (abs fmt.First))])
    add props (value "jc" fmt.Align)
    let p = node "p" [props]
    rich p txt fmt.Size fmt.Bold
    p
let content = ResizeArray<XElement>()
let para fmt txt = content.Add(paragraph fmt txt)
let forms () =
    let institution newPage =
        let lines = (between @"{\centering" @"\par}}" front).Split('\n') |> Array.filter (fun t -> t.Trim()<>"" && not (t.Contains "medskip"))
        for i,s in Array.indexed lines do
            let ministry = if newPage then constants["ministry"].ToUpperInvariant() else constants["ministry"]
            let line = s.Trim().TrimEnd('\\').Replace(@"\par","").Replace("#1",ministry)
            para {center with Before=(if i=5 then 8 else 0);New=newPage && i=0} line
    let sign indent before txt = para {left with Left=indent;Line=264;Before=before} txt
    let date = "___.____."+constants["courseyear"]
    let dateField = "«___» ____________ 20__~г."
    institution false
    para {center with Before=73;After=24;Bold=true} (constants["coursetopic"].ToUpperInvariant().Replace(" ДЛЯ ","\nДЛЯ "))
    para center ("Курсовая работа\nпо дисциплине\n"+constants["coursename"])
    sign 92. 54 ("Студент гр. "+constants["studentgroup"])
    sign 92. 0 ("__________  "+constants["coursestudent"])
    sign 92. 0 date
    sign 92. 14 "Руководитель"
    sign 92. 0 constants["supervisorposition"]
    para {left with Left=61.;Line=264;Tabs=[("left",92.,"none")]} ("__________\t__________  "+constants["supervisor"])
    sign 92. 0 date
    para {center with Before=194} ("Томск "+constants["courseyear"])
    institution true
    sign 87. 19 "Утверждаю:"
    sign 87. 0 "Зав. кафедрой КИБЭВС"
    sign 87. 0 ("_____________ "+constants["chairhead"])
    sign 87. 0 dateField
    para {center with Before=18;Bold=true} "ЗАДАНИЕ"
    para {center with After=18} ("на курсовую работу по дисциплине\n"+constants["coursename"])
    for line in (between @"\setstretch{1.25}" @"\vspace" front).Trim().Split('\n') do
        line.Replace(@"\par","").Replace(@"\datefield",dateField).Replace(@"\ "," ")
        |> replace @"\\rule\{.*?\}\{.*?\}" "________________" |> sub @"\\(\w+)" expand
        |> para {normal with Line=288}
    sign 85. 22 "Задание принял к исполнению"
    sign 85. 0 date
    sign 85. 0 ("_____________ / "+constants["studentsign"])
forms()

let renderTable key (rows:(string*int)[][]) =
    let cols = rows[0] |> Array.sumBy snd
    let disc = key="disc"
    let widths =
        let first x = x::List.replicate (cols-1) ((165.-x)/float (cols-1))
        match key with
        | "disc" -> [135.]
        | "tab:joint" -> [51.;12.] @ List.replicate 6 17.
        | "tab:trial" -> [25.;27.;27.;25.;26.;35.]
        | "tab:criteria" -> [15.;94.;34.;22.]
        | "tab:alts" -> [16.;26.;30.;93.]
        | "tab:load" -> [57.;40.;41.;27.]
        | "tab:test" -> [35.;65.;65.]
        | "tab:rules" -> first 49.
        | "tab:ballots" | "tab:check" -> first 25.
        | "tab:iter" -> first 19.
        | "tab:individual" | "tab:single" | "tab:reserve" -> first 30.
        | "tab:pairs" -> first 32.
        | _ -> first 26.
    let borders = node "tblBorders" [for edge in ["top";"left";"bottom";"right";"insideH";"insideV"] ->
                                        node edge [prop "val" "single";prop "sz" 5;prop "color" "000000"]]
    let margins = node "tblCellMar" [for edge in ["top";"left";"bottom";"right"] ->
                                        node edge [prop "type" "dxa";prop "w" (if edge="top" || edge="bottom" then 15 else 48)]]
    let properties = node "tblPr" [node "tblW" [prop "type" "auto";prop "w" 0];value "jc" "center"
                                   borders;node "tblLayout" [prop "type" "fixed"];margins]
    let tbl = node "tbl" [properties;node "tblGrid" [for width in widths -> node "gridCol" [prop "w" (mm width)]]]
    for j,cells in Array.indexed rows do
        let pr = node "trPr" [node "cantSplit" []]
        if disc then add pr (node "trHeight" [prop "val" (mm 135.);prop "hRule" "exact"])
        elif j=0 || (j=1 && (key="tab:joint" || key="tab:ballots")) then add pr (node "tblHeader" [])
        let tr = node "tr" [pr]
        let mutable i = 0
        for txt,span in cells do
            let cellW = widths[i..i+span-1] |> List.sum |> mm
            let tc = node "tcPr" [node "tcW" [prop "type" "dxa";prop "w" cellW]]
            if span>1 then add tc (value "gridSpan" span)
            add tc (value "vAlign" "center")
            let isLeft = (key="tab:joint" && i=0 && j>=2) || key="tab:test" || (key="tab:alts" && i>0) ||
                         (key="tab:criteria" && i=1) || (key="tab:load" && i=0)
            let fmt = if isLeft then left else center
            let p = paragraph {fmt with Size=(if disc then 14 else 12);Keep=j<rows.Length-1;Together=true} (txt.Replace(@"\newline ","\n"))
            add tr (node "tc" [tc;p])
            i <- i+span
        add tbl tr
    content.Add tbl
let figure title i =
    let target = $"media/image{i}.png"
    let id = register "image" target
    let png = File.ReadAllBytes(file $"plot-{i}.png")
    let dimension offset = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(png.AsSpan(offset,4))
    let cx = (if i=1 then 150 else 129)*36000
    let cy = int (float cx*float (dimension 20)/float (dimension 16))
    let drawing = XElement.Parse($"""<w:drawing xmlns:w="{w}" xmlns:r="{rel}"
        xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
        xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
        xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">
        <wp:inline><wp:extent cx="{cx}" cy="{cy}"/><wp:docPr id="{i}" name="Рисунок {i}"/>
          <wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect="1"/></wp:cNvGraphicFramePr>
          <a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">
            <pic:pic><pic:nvPicPr><pic:cNvPr id="{i}" name="plot-{i}.png"/><pic:cNvPicPr/></pic:nvPicPr>
            <pic:blipFill><a:blip r:embed="{id}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>
            <pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>
            </pic:pic>
          </a:graphicData></a:graphic>
        </wp:inline></w:drawing>""")
    let p = paragraph {center with Before=7;Keep=true} ""
    add p (node "r" [drawing])
    content.Add p
    para {center with Before=4;After=15} title
let toc () =
    para {center with After=17;New=true;Style="Heading1"} "Оглавление"
    for i,(name,level,id) in Seq.indexed headings do
        let p = paragraph {left with Line=360;Left=(if level=2 then 3.5 else 0.);Tabs=[("right",164.5,"dot")]} (name+"\t")
        let page = pages[i]+(if name.StartsWith "Приложение" then 1 else 0)
        field p ("PAGEREF "+id+ @" \h") page
        content.Add p
let render () =
    let mutable tables = 0
    for i,b in Seq.indexed blocks do
        let previous = if i=0 then None else Some blocks[i-1]
        let next = if i=blocks.Count-1 then None else Some blocks[i+1]
        let notation = match next with Some (Notation _) -> true | _ -> false
        match b with
        | Contents -> toc()
        | DiscEnvelope ->
            renderTable "disc" [|[|("Место для вклейки конверта с диском",1)|]|]
        | Heading(name,level,id) ->
            let start = level=1 || pageHeads.Contains(name[name.IndexOf(' ')+1..])
            let before = match previous with Some (Heading _) -> 0 | _ -> if start then 0 else 17
            let p = paragraph {center with Style="Heading"+string level;New=start;Keep=true;Before=before;After=17} name
            if id<>"" then
                p.Element(w+"pPr").AddAfterSelf(node "bookmarkStart" [prop "id" i;prop "name" id])
                add p (node "bookmarkEnd" [prop "id" i])
            content.Add p
        | Paragraph text ->
            let before = match previous with Some (Table _) -> 10 | _ -> 0
            let keep = match next with Some (Equation _) -> true | _ -> false
            let after = if next=Some DiscEnvelope then 31 else 0
            para {normal with Before=before;Keep=keep;After=after;New=text.StartsWith "PAGESTART "} (text.Replace("PAGESTART ",""))
        | Bibliography t -> para {normal with Together=true} t
        | Notation(t,tag) ->
            let fmt = {left with Left=12.5;First=(if tag="" then 0. else -12.5);Line=360;Keep=notation;Tabs=[("left",12.5,"none")]}
            para fmt (if tag="" then t else tag+"\t"+t)
        | Equation(t,n) ->
            let fmt = {left with Before=9;After=10;Keep=notation;Tabs=["center",82.5,"none";"right",164.5,"none"]}
            para fmt ("\t"+t+"\t"+n)
        | Figure(title,i) -> figure title i
        | Table(title,key,rows) ->
            para {left with Before=7;After=4;Keep=true;Size=12} title
            renderTable key rows
            tables <- tables+1
    if tables<>Regex.Matches(aux,@"\\newlabel\{tab:").Count then failwith "Проверьте таблицы"
    printfn "DOCX, %d таблиц, %d рисунка, %d источника" tables plots.Count cites.Count
render()
let save () =
    let path = file "OpenSOC.docx"
    File.Copy("word-template.docx",path,true)
    use zip = ZipFile.Open(path,ZipArchiveMode.Update)
    let change name modify =
        let root = xml zip name
        modify root
        zip.GetEntry(name).Delete()
        use output = zip.CreateEntry(name).Open()
        root.Save(output,SaveOptions.DisableFormatting)
    change "word/document.xml" (fun root ->
        let body = root.Element(w+"body")
        let sect = body.Element(w+"sectPr")
        body.RemoveNodes()
        for elem in content do add body elem
        add body sect)
    change "word/_rels/document.xml.rels" (fun root -> for link in links do add root link)
    change "docProps/core.xml" (fun root ->
        let dc = XNamespace.Get "http://purl.org/dc/elements/1.1/"
        add root (element dc "creator" ["Репников Никита Иванович"])
        add root (element dc "title" [constants["coursetopic"]])
        add root (element dc "subject" [constants["coursename"]]))
    for i in 1..plots.Count do
        zip.CreateEntryFromFile(file $"plot-{i}.png",$"word/media/image{i}.png") |> ignore
save()
