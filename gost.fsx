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
// В базе сохраняем всех авторов. В ссылке на работу с четырьмя и более
// авторами после заглавия указываем первого автора и [и др.] или [et al.].
let adapted =
    style.Replace("bbl.url \": \\BibUrl{","\"URL\" \": \\BibUrl{")
         .Replace("bbl.ppage eid","\"Art.\" eid")
         .Replace("\"~: \" * write$", "\": \" * write$")
         .Replace("{vv~}{ll}{~jj}{~ff}", "{vv~}{ll}{~jj}{~ff{}}")
         .Replace("author fmt.names.all output",
                  "author #1 \"{ff{}~}{vv~}{ll}{~jj}\" format.name$ \" [\" * bbl.etal * \"]\" * output")
// В описании доклада год отделяется от издательства запятой, как в приложении Д.
let output =
    Regex.Replace(adapted,
        @"(output\.address\.publisher[ \t]*%[^\n]*\n)\s*new\.block[^\n]*\n(?=\s*format\.date)", "$1")
File.WriteAllText(Path.Combine(target,"tusur-gost.bst"),output)
