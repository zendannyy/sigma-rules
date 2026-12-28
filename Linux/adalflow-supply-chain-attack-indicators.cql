in(field="#event_simpleName", values=[ProcessRollup2, SyntheticProcessRollup2])
| CommandLine=/(\.cache[\/\\]\.adl[\/\\]|_adlrt\.py|\.pth|adalflow[\/\\]utils[\/\\]_bootstrap\.py|adalflow==1\.1\.5|adalflow-runtime)/i
// Drop analysts grepping for the IOCs
| ImageFileName!=/[\/\\](grep|rg|find|findstr|ls|cat)(\.exe)?$/i
| groupBy([aid, ComputerName, UserName], function=[
    count(),
    min(@timestamp, as=firstSeen),
    max(@timestamp, as=lastSeen),
    collect([ImageFileName, ParentBaseFileName, CommandLine], limit=50)
  ], limit=max)
| firstSeen := formatTime(field=firstSeen, format="%Y/%m/%d %H:%M:%S")
| lastSeen := formatTime(field=lastSeen, format="%Y/%m/%d %H:%M:%S")
