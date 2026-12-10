// hunting rule for exploit activity 
#event_simpleName=ProcessRollup2 
| ParentBaseFileName=/^w3wp\.exe$/i
| CommandLine=/findstr\.exe/i
| CommandLine=/(machineKey|AutoGenKeys|validationKey|decryptionKey)/i 
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])g