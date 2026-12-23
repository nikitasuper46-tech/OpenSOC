// ОС ТУСУР 01-2021, приложение Д. Производный стиль записывается только в каталог сборки.
open System.IO
open System.Text
open System.Text.RegularExpressions
open System.Diagnostics
let target = fsi.CommandLineArgs[1]
let source =
    let info = ProcessStartInfo("kpsewhich","ugost2008.bst",RedirectStandardOutput=true,UseShellExecute=false)
    use p = Process.Start info
    let path = p.StandardOutput.ReadToEnd().Trim()
    p.WaitForExit()
    if p.ExitCode<>0 || not (File.Exists path) then failwith "В TeX Live требуется пакет gost"
    File.ReadAllText(path,Encoding.Latin1).Split(@"\endinput").[0]
// BibTeX в некоторых поставках TeX Live кодирует отдельные байты как ^^hh.
let raw = Regex.Replace(source,@"\^\^([a-f0-9]{2})",fun m -> string (char (System.Convert.ToByte(m.Groups[1].Value,16))))
let style = Encoding.UTF8.GetString(Encoding.Latin1.GetBytes raw)
let output = style.Replace("bbl.url \": \\BibUrl{","\"URL\" \": \\BibUrl{").Replace("bbl.ppage eid","\"Art.\" eid")
File.WriteAllText(Path.Combine(target,"tusur-gost.bst"),output)
