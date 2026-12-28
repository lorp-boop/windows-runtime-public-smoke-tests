// Public, synthetic-only Windows native admission helper. No project material.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
public sealed class PublicAcFixture : IDisposable {
 [StructLayout(LayoutKind.Sequential)] struct SECATTR {public uint Length;public IntPtr Descriptor;[MarshalAs(UnmanagedType.Bool)]public bool Inherit;}
 [StructLayout(LayoutKind.Sequential)] struct SA {public IntPtr Sid;public uint Attributes;}
 [StructLayout(LayoutKind.Sequential)] struct SC {public IntPtr Sid, Caps; public uint Count, Reserved;}
 [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct SI {
  public uint cb; public string lpReserved,lpDesktop,lpTitle; public uint dwX,dwY,dwXSize,dwYSize,dwXCountChars,dwYCountChars,dwFillAttribute,dwFlags;
  public ushort wShowWindow,cbReserved2; public IntPtr lpReserved2,hStdInput,hStdOutput,hStdError;
 }
 [StructLayout(LayoutKind.Sequential)] struct SIX {public SI Startup;public IntPtr Attributes;}
 [StructLayout(LayoutKind.Sequential)] struct PI {public IntPtr Process,Thread;public uint Pid,Tid;}
 [StructLayout(LayoutKind.Sequential)] struct JOBB {public long PerProcessUserTimeLimit,PerJobUserTimeLimit;public uint LimitFlags;public UIntPtr MinimumWorkingSetSize,MaximumWorkingSetSize;public uint ActiveProcessLimit;public UIntPtr Affinity;public uint PriorityClass,SchedulingClass;}
 [StructLayout(LayoutKind.Sequential)] struct IO {public ulong ReadOperationCount,WriteOperationCount,OtherOperationCount,ReadTransferCount,WriteTransferCount,OtherTransferCount;}
 [StructLayout(LayoutKind.Sequential)] struct JOBX {public JOBB BasicLimitInformation;public IO IoInfo;public UIntPtr ProcessMemoryLimit,JobMemoryLimit,PeakProcessMemoryUsed,PeakJobMemoryUsed;}
 [DllImport("userenv.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int CreateAppContainerProfile(string name,string display,string description,IntPtr caps,uint n,out IntPtr sid);
 [DllImport("userenv.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int DeleteAppContainerProfile(string name);
 [DllImport("userenv.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int DeriveAppContainerSidFromAppContainerName(string name,out IntPtr sid);
 [DllImport("userenv.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int GetAppContainerFolderPath(string sid,out IntPtr path);
 [DllImport("advapi32.dll",ExactSpelling=true)] static extern IntPtr FreeSid(IntPtr sid);
 [DllImport("ole32.dll",ExactSpelling=true)] static extern void CoTaskMemFree(IntPtr p);
 [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,uint flags,ref IntPtr size);
 [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)] static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,UIntPtr attribute,IntPtr value,IntPtr size,IntPtr prev,IntPtr ret);
 [DllImport("kernel32.dll",ExactSpelling=true)] static extern void DeleteProcThreadAttributeList(IntPtr list);
 // Microsoft CreateRestrictedToken and CreateProcessAsUserW: restrict the current token, not another account.
 [DllImport("kernel32.dll",ExactSpelling=true)] static extern IntPtr GetCurrentProcess();
 [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)] static extern bool SetHandleInformation(IntPtr handle,uint mask,uint flags);
 [DllImport("kernel32.dll",ExactSpelling=true)] static extern IntPtr LocalFree(IntPtr p);
 [DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl,uint rev,out IntPtr desc,out uint size);
 [DllImport("user32.dll",SetLastError=true,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern IntPtr CreateWindowStationW(string name,uint flags,uint access,ref SECATTR attr);
 [DllImport("user32.dll",SetLastError=true,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern IntPtr OpenWindowStationW(string name,bool inherit,uint access);
 [DllImport("user32.dll",SetLastError=true,ExactSpelling=true)] static extern IntPtr GetProcessWindowStation();
 [DllImport("user32.dll",SetLastError=true,ExactSpelling=true)] static extern bool SetProcessWindowStation(IntPtr station);
 [DllImport("user32.dll",SetLastError=true,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern IntPtr CreateDesktopW(string name,IntPtr device,IntPtr devmode,uint flags,uint access,ref SECATTR attr);
 [DllImport("user32.dll",SetLastError=true,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern IntPtr OpenDesktopW(string name,uint flags,bool inherit,uint access);
 [DllImport("user32.dll",SetLastError=true,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern bool GetUserObjectInformationW(IntPtr obj,int index,IntPtr info,uint len,out uint needed);
 [DllImport("user32.dll",SetLastError=true,ExactSpelling=true)] static extern bool GetUserObjectSecurity(IntPtr obj,ref uint requested,[Out] byte[] buffer,uint len,out uint needed);
 [DllImport("user32.dll",SetLastError=true,ExactSpelling=true)] static extern bool CloseDesktop(IntPtr desktop);
 [DllImport("user32.dll",SetLastError=true,ExactSpelling=true)] static extern bool CloseWindowStation(IntPtr station);
 [DllImport("kernel32.dll",SetLastError=true,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern bool CreateProcessW(string app,StringBuilder cmd,IntPtr pa,IntPtr ta,bool inherit,uint flags,IntPtr env,string cwd,ref SIX si,out PI pi);
 [DllImport("kernel32.dll",SetLastError=true,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern bool RemoveDirectoryW(string path);
 [DllImport("kernel32.dll",SetLastError=true,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern IntPtr CreateJobObjectW(IntPtr sa,string name);
 [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)] static extern bool SetInformationJobObject(IntPtr job,int cls,IntPtr data,uint size);
 [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)] static extern bool QueryInformationJobObject(IntPtr job,int cls,IntPtr data,uint size,out uint ret);
 [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)] static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
 [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)] static extern bool IsProcessInJob(IntPtr process,IntPtr job,out bool result);
 [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)] static extern uint ResumeThread(IntPtr thread);
 [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)] static extern bool TerminateJobObject(IntPtr job,uint code);
 [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)] static extern bool TerminateProcess(IntPtr process,uint code);
 [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)] static extern uint WaitForSingleObject(IntPtr handle,uint ms);
 [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)] static extern bool GetExitCodeProcess(IntPtr handle,out uint code);
 [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)] static extern IntPtr OpenProcess(uint access,bool inherit,uint id);
 [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)] static extern bool CloseHandle(IntPtr handle);
 [DllImport("advapi32.dll",SetLastError=true,ExactSpelling=true)] static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr token);
 [DllImport("advapi32.dll",SetLastError=true,ExactSpelling=true)] static extern bool GetTokenInformation(IntPtr token,int cls,IntPtr buf,uint size,out uint returned);
 [DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern bool LookupPrivilegeNameW(string system,IntPtr luid,StringBuilder name,ref uint size);
 [DllImport("advapi32.dll",ExactSpelling=true)] static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);
 [DllImport("advapi32.dll",ExactSpelling=true)] static extern IntPtr GetSidSubAuthority(IntPtr sid,uint index);
 IntPtr profileSid,job,root,thread,station,desktop; string profile,stationName; bool assigned,launched,deleted;
 public string Sid {get;private set;}
 public uint Pid {get;private set;}
 public string LastTokenStage {get;private set;}
 public string LastPrivilegeClass {get;private set;}
 public bool RestrictedCallerVerified {get;private set;}
 public bool PrivateDesktopVerified {get;private set;}
 public string StationName {get{return stationName;}}
 static void Need(bool b,string tag){if(!b)throw new InvalidOperationException(tag+":"+Marshal.GetLastWin32Error());}
 static IntPtr Query(IntPtr token,int cls) {
  uint n; GetTokenInformation(token,cls,IntPtr.Zero,0,out n);
  Need(n>0&&n<1048576,"TOKEN_SIZE");
  IntPtr b=Marshal.AllocHGlobal((int)n);
  if(!GetTokenInformation(token,cls,b,n,out n)){Marshal.FreeHGlobal(b);throw new InvalidOperationException("TOKEN_QUERY");}
  return b;
 }
 static int ReadInt(IntPtr token,int cls){IntPtr b=Query(token,cls);try{return Marshal.ReadInt32(b);}finally{Marshal.FreeHGlobal(b);}}
 public static string Derive(string name){IntPtr s;int hr=DeriveAppContainerSidFromAppContainerName(name,out s);if(hr!=0||s==IntPtr.Zero)throw new InvalidOperationException("DERIVE_PROFILE");try{return new SecurityIdentifier(s).Value;}finally{FreeSid(s);}}
 public string ProfileFolder(){IntPtr p;int hr=GetAppContainerFolderPath(Sid,out p);if(hr!=0||p==IntPtr.Zero)throw new InvalidOperationException("PROFILE_FOLDER");try{return Marshal.PtrToStringUni(p);}finally{CoTaskMemFree(p);}}
 public PublicAcFixture(string name) {
  if(!System.Text.RegularExpressions.Regex.IsMatch(name,"^public\\.acfixture\\.[a-f0-9]{32}$"))throw new ArgumentException("PROFILE_NAME");
  profile=name;int hr=CreateAppContainerProfile(name,"Public synthetic fixture","Temporary public test",IntPtr.Zero,0,out profileSid);
  if(hr!=0||profileSid==IntPtr.Zero)throw new InvalidOperationException("PROFILE_CREATE");
  Sid=new SecurityIdentifier(profileSid).Value;
  if(Sid!=Derive(name)){Dispose();throw new InvalidOperationException("SID_MISMATCH");}
 }
 bool LeastPrivilege(IntPtr token) {
  IntPtr b=IntPtr.Zero;
  try {
   // Group list: exact administrator SID cannot be enabled. SID_AND_ATTRIBUTES alignment.
   LastTokenStage="ADMIN_GROUP";b=Query(token,2);int count=Marshal.ReadInt32(b);if(count<0||count>4096)return false;int off=IntPtr.Size==8?8:4;int step=IntPtr.Size==8?16:8;
   for(int i=0;i<count;i++){IntPtr g=Marshal.ReadIntPtr(b,off+i*step);uint attr=(uint)Marshal.ReadInt32(b,off+i*step+IntPtr.Size);if(g!=IntPtr.Zero&&new SecurityIdentifier(g).Value=="S-1-5-32-544"&&(attr&4)!=0)return false;}
   Marshal.FreeHGlobal(b);b=IntPtr.Zero;
   // No privilege beyond the single ordinary traversal privilege may be enabled.
   LastTokenStage="PRIVILEGES";b=Query(token,3);int n=Marshal.ReadInt32(b);if(n<0||n>128)return false;
   for(int i=0;i<n;i++){IntPtr luid=IntPtr.Add(b,4+12*i);uint attrs=(uint)Marshal.ReadInt32(luid,8);if((attrs&2)!=0){uint len=128;StringBuilder name=new StringBuilder(128);if(!LookupPrivilegeNameW(null,luid,name,ref len))return false;if(name.ToString()!="SeChangeNotifyPrivilege"){string q=name.ToString();LastPrivilegeClass=(q=="SeIncreaseWorkingSetPrivilege"||q=="SeTimeZonePrivilege"||q=="SeUndockPrivilege"||q=="SeShutdownPrivilege"||q=="SeDebugPrivilege"||q=="SeImpersonatePrivilege")?q:"other";return false;}}}

   return true;
  } finally {if(b!=IntPtr.Zero)Marshal.FreeHGlobal(b);}
 }
 static bool PrivateObjectAcl(IntPtr obj,HashSet<string> expected) {
  uint requested=4,needed;GetUserObjectSecurity(obj,ref requested,null,0,out needed);
  if(needed==0||needed>65536)return false;
  byte[] bytes=new byte[(int)needed];if(!GetUserObjectSecurity(obj,ref requested,bytes,needed,out needed))return false;
  var sd=new System.Security.AccessControl.RawSecurityDescriptor(bytes,0);
  if((sd.ControlFlags&System.Security.AccessControl.ControlFlags.DiscretionaryAclProtected)==0||sd.DiscretionaryAcl==null||sd.DiscretionaryAcl.Count!=expected.Count)return false;
  var ids=new HashSet<string>(StringComparer.Ordinal);
  foreach(System.Security.AccessControl.GenericAce a in sd.DiscretionaryAcl){
   var ace=a as System.Security.AccessControl.CommonAce;
   if(ace==null||ace.AceQualifier!=System.Security.AccessControl.AceQualifier.AccessAllowed||ace.AccessMask==0)return false;
   ids.Add(ace.SecurityIdentifier.Value);
  }
  return ids.SetEquals(expected);
 }
 static bool Noninteractive(IntPtr stationHandle){
  IntPtr flags=Marshal.AllocHGlobal(12);
  try{uint required;Need(GetUserObjectInformationW(stationHandle,1,flags,12,out required),"STATION_FLAGS");return (Marshal.ReadInt32(flags,8)&1)==0;}
  finally{Marshal.FreeHGlobal(flags);}
 }
 static HashSet<string> ExactDesktopSids(string admin,string standard,string package){
  foreach(string s in new string[]{admin,standard})if(!System.Text.RegularExpressions.Regex.IsMatch(s,"^S-1-5-21(?:-[0-9]+){4}$"))throw new InvalidOperationException("DESKTOP_SID");
  if(!System.Text.RegularExpressions.Regex.IsMatch(package,"^S-1-15-2(?:-[0-9]+)+$"))throw new InvalidOperationException("DESKTOP_SID");
  var ids=new HashSet<string>(new string[]{"S-1-5-18",admin,standard,package},StringComparer.Ordinal);
  if(ids.Count!=4)throw new InvalidOperationException("DESKTOP_SID_COLLISION");return ids;
 }
 // Only host creates a new station. The standard account receives access to these two unique
 // synthetic objects, never a privilege or any access on an existing interactive desktop.
 public sealed class OwnedDesktop : IDisposable {
   IntPtr ownStation,ownDesktop;string name;public bool Verified {get;private set;}
   public OwnedDesktop(string uniqueName,string standard,string package){
    if(!System.Text.RegularExpressions.Regex.IsMatch(uniqueName,"^PublicAc_[a-f0-9]{32}$")||!StationAbsent(uniqueName))throw new InvalidOperationException("STATION_COLLISION");
    name=uniqueName;string admin=WindowsIdentity.GetCurrent().User.Value;
    var ids=ExactDesktopSids(admin,standard,package);
    IntPtr sd;uint len;Need(ConvertStringSecurityDescriptorToSecurityDescriptorW("D:P(A;;GA;;;SY)(A;;GA;;;"+admin+")(A;;GA;;;"+standard+")(A;;GA;;;"+package+")",1,out sd,out len),"DESKTOP_DESCRIPTOR");
    try{
     SECATTR attr=new SECATTR{Length=(uint)Marshal.SizeOf(typeof(SECATTR)),Descriptor=sd,Inherit=false};
     ownStation=CreateWindowStationW(name,1,0x10000000,ref attr);Need(ownStation!=IntPtr.Zero,"HOST_STATION_CREATE");
     Need(Noninteractive(ownStation),"STATION_VISIBLE");
     IntPtr prev=GetProcessWindowStation();Need(prev!=IntPtr.Zero&&prev!=ownStation,"STATION_PREVIOUS");
     Need(SetProcessWindowStation(ownStation),"STATION_SELECT");
     try{ownDesktop=CreateDesktopW("Fixture",IntPtr.Zero,IntPtr.Zero,0,0x10000000,ref attr);Need(ownDesktop!=IntPtr.Zero,"DESKTOP_CREATE");}
     finally{Need(SetProcessWindowStation(prev),"STATION_RESTORE");}
     Need(PrivateObjectAcl(ownStation,ids)&&PrivateObjectAcl(ownDesktop,ids),"DESKTOP_ACL");Verified=true;
    }catch{Dispose();throw;}finally{LocalFree(sd);}
   }
   public bool CloseOwned(){
    if(ownDesktop!=IntPtr.Zero){if(!CloseDesktop(ownDesktop))return false;ownDesktop=IntPtr.Zero;}
    if(ownStation!=IntPtr.Zero){if(!CloseWindowStation(ownStation))return false;ownStation=IntPtr.Zero;}
    return StationAbsent(name);
   }
   public void Dispose(){CloseOwned();}
 }
 string UseOwnedDesktop(string name,string admin) {
  if(!System.Text.RegularExpressions.Regex.IsMatch(name,"^PublicAc_[a-f0-9]{32}$"))throw new InvalidOperationException("STATION_NAME");
  stationName=name;string standard=WindowsIdentity.GetCurrent().User.Value;var ids=ExactDesktopSids(admin,standard,Sid);
  station=OpenWindowStationW(name,false,0x10000000);Need(station!=IntPtr.Zero,"WORKER_STATION_OPEN");
  Need(Noninteractive(station),"STATION_VISIBLE");
  IntPtr previous=GetProcessWindowStation();Need(previous!=IntPtr.Zero&&previous!=station,"STATION_PREVIOUS");
  Need(SetProcessWindowStation(station),"STATION_SELECT");
  try{desktop=OpenDesktopW("Fixture",0,false,0x10000000);Need(desktop!=IntPtr.Zero,"WORKER_DESKTOP_OPEN");}
  finally{Need(SetProcessWindowStation(previous),"STATION_RESTORE");}
  Need(PrivateObjectAcl(station,ids)&&PrivateObjectAcl(desktop,ids),"DESKTOP_ACL");
  PrivateDesktopVerified=true;return stationName+"\\Fixture";
 }
 public bool ClosePrivateDesktop() {
  // Worker only releases its own handles. Host and independent readback prove station destruction.
  if(desktop!=IntPtr.Zero){if(!CloseDesktop(desktop))return false;desktop=IntPtr.Zero;}
  if(station!=IntPtr.Zero){if(!CloseWindowStation(station))return false;station=IntPtr.Zero;}
  return true;
 }
 public static bool StationAbsent(string name){
  if(!System.Text.RegularExpressions.Regex.IsMatch(name,"^PublicAc_[a-f0-9]{32}$"))return false;
  IntPtr exact=OpenWindowStationW(name,false,0x00020000);
  if(exact!=IntPtr.Zero){CloseWindowStation(exact);return false;}
  int err=Marshal.GetLastWin32Error();return err==2||err==123;
 }
 public void Launch(string exe,string probe,string cwd,string[] arguments,string[] entries,string mode,string hostStation,string hostSid) {
  if(launched||deleted)throw new InvalidOperationException("LAUNCH_ONCE");
  if(!System.IO.Path.IsPathRooted(exe)||!System.IO.Path.IsPathRooted(probe)||!System.IO.Path.IsPathRooted(cwd))throw new ArgumentException("PATH");
  // Only controller-constructed literal args, no quotes/newlines; paths quoted here.
  StringBuilder cmd;
  if(mode=="system"){
   string expected=System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),"cmd.exe");
   if(!String.Equals(exe,expected,StringComparison.OrdinalIgnoreCase)||arguments.Length!=0)throw new ArgumentException("SYSTEM_PROBE");
   cmd=new StringBuilder("\""+exe+"\" /d /c exit 0");
  } else if(mode=="node-version"){
   if(!String.Equals(System.IO.Path.GetFileName(exe),"node.exe",StringComparison.OrdinalIgnoreCase)||arguments.Length!=0)throw new ArgumentException("VERSION_PROBE");
   cmd=new StringBuilder("\""+exe+"\" --version");
  } else if(mode=="normal"){
   cmd=new StringBuilder("\""+exe+"\" --preserve-symlinks --preserve-symlinks-main \""+probe+"\"");
   foreach(string a in arguments){if(a.IndexOfAny(new char[]{'"','\r','\n','\0'})>=0||a.EndsWith("\\"))throw new ArgumentException("ARG");cmd.Append(" \"").Append(a).Append("\"");}
  } else throw new ArgumentException("PROBE_MODE");
  Array.Sort(entries,StringComparer.OrdinalIgnoreCase);
  foreach(string e in entries){if(e.IndexOf('\0')>=0||e.IndexOf('=')<=0)throw new ArgumentException("ENV");}
  IntPtr env=Marshal.StringToHGlobalUni(String.Join("\0",entries)+"\0\0");
  IntPtr size=IntPtr.Zero,list=IntPtr.Zero,sc=IntPtr.Zero,jobSettings=IntPtr.Zero,restricted=IntPtr.Zero,handleList=IntPtr.Zero;bool init=false;System.IO.FileStream input=null,output=null;
  try {
   job=CreateJobObjectW(IntPtr.Zero,null);Need(job!=IntPtr.Zero,"JOB_CREATE");
   JOBX x=new JOBX();x.BasicLimitInformation.LimitFlags=0x2000; // KILL_ON_JOB_CLOSE, no breakaway flags.
   int z=Marshal.SizeOf(typeof(JOBX));jobSettings=Marshal.AllocHGlobal(z);Marshal.StructureToPtr(x,jobSettings,false);
   Need(SetInformationJobObject(job,9,jobSettings,(uint)z),"JOB_LIMIT");
   uint ret;Need(QueryInformationJobObject(job,9,jobSettings,(uint)z,out ret),"JOB_LIMIT_READ");
   JOBX actual=(JOBX)Marshal.PtrToStructure(jobSettings,typeof(JOBX));Need(actual.BasicLimitInformation.LimitFlags==0x2000,"JOB_LIMIT_MATCH");
   // Only two explicitly inherited, fixture-local synthetic handles (no inherited runner handles).
   string stdIn=System.IO.Path.Combine(cwd,"stdin-empty"),stdOut=System.IO.Path.Combine(cwd,"stdio-diagnostic");
   input=new System.IO.FileStream(stdIn,System.IO.FileMode.CreateNew,System.IO.FileAccess.ReadWrite,System.IO.FileShare.ReadWrite);
   output=new System.IO.FileStream(stdOut,System.IO.FileMode.CreateNew,System.IO.FileAccess.ReadWrite,System.IO.FileShare.ReadWrite);
   IntPtr source=input.SafeFileHandle.DangerousGetHandle(),sink=output.SafeFileHandle.DangerousGetHandle();
   Need(SetHandleInformation(source,1,1)&&SetHandleInformation(sink,1,1),"FIXTURE_HANDLE_FLAGS");
   InitializeProcThreadAttributeList(IntPtr.Zero,2,0,ref size);Need(size.ToInt64()>0&&size.ToInt64()<65536,"ATTR_SIZE");
   list=Marshal.AllocHGlobal(size);Need(InitializeProcThreadAttributeList(list,2,0,ref size),"ATTR_INIT");init=true;
   SC caps=new SC{Sid=profileSid,Caps=IntPtr.Zero,Count=0,Reserved=0};int capSize=Marshal.SizeOf(typeof(SC));
   sc=Marshal.AllocHGlobal(capSize);Marshal.StructureToPtr(caps,sc,false);
   Need(UpdateProcThreadAttribute(list,0,new UIntPtr(0x00020009),sc,new IntPtr(capSize),IntPtr.Zero,IntPtr.Zero),"ATTR_CAPS");
   handleList=Marshal.AllocHGlobal(2*IntPtr.Size);Marshal.WriteIntPtr(handleList,0,source);Marshal.WriteIntPtr(handleList,IntPtr.Size,sink);
   Need(UpdateProcThreadAttribute(list,0,new UIntPtr(0x00020002),handleList,new IntPtr(2*IntPtr.Size),IntPtr.Zero,IntPtr.Zero),"ATTR_HANDLE_LIST");
   SIX si=new SIX();si.Startup.cb=(uint)Marshal.SizeOf(typeof(SIX));si.Attributes=list;
   si.Startup.dwFlags=0x100;si.Startup.hStdInput=source;si.Startup.hStdOutput=sink;si.Startup.hStdError=sink;
   si.Startup.lpDesktop=UseOwnedDesktop(hostStation,hostSid);
   IntPtr caller;
   Need(OpenProcessToken(GetCurrentProcess(),0x0008,out caller),"STANDARD_CALLER_TOKEN");
   try{Need(ReadInt(caller,29)==0&&ReadInt(caller,20)==0&&LeastPrivilege(caller),"STANDARD_CALLER_NONCONFORMING");RestrictedCallerVerified=true;}
   finally{CloseHandle(caller);}
   PI pi;Need(CreateProcessW(exe,cmd,IntPtr.Zero,IntPtr.Zero,true,0x08080404,env,cwd,ref si,out pi),"CREATE_SUSPENDED_STANDARD");
   root=pi.Process;thread=pi.Thread;Pid=pi.Pid;launched=true;
   if(!AssignProcessToJobObject(job,root)){TerminateProcess(root,91);throw new InvalidOperationException("JOB_ASSIGN");}
   assigned=true;
  } finally {if(input!=null){SetHandleInformation(input.SafeFileHandle.DangerousGetHandle(),1,0);input.Dispose();}if(output!=null){SetHandleInformation(output.SafeFileHandle.DangerousGetHandle(),1,0);output.Dispose();}if(handleList!=IntPtr.Zero)Marshal.FreeHGlobal(handleList);if(restricted!=IntPtr.Zero)CloseHandle(restricted);if(init)DeleteProcThreadAttributeList(list);if(list!=IntPtr.Zero)Marshal.FreeHGlobal(list);if(sc!=IntPtr.Zero)Marshal.FreeHGlobal(sc);if(jobSettings!=IntPtr.Zero)Marshal.FreeHGlobal(jobSettings);Marshal.FreeHGlobal(env);}
 }
 public bool TokenConforms(uint pid) {
  LastTokenStage="PROCESS_OPEN";LastPrivilegeClass="none";
  IntPtr process=pid==Pid?root:OpenProcess(0x00101000,false,pid);
  if(process==IntPtr.Zero)return false;
  IntPtr token=IntPtr.Zero,b=IntPtr.Zero;
  try {
   LastTokenStage="JOB_MEMBERSHIP";bool inside;Need(IsProcessInJob(process,job,out inside),"JOB_MEMBERSHIP");if(!inside)return false;
   LastTokenStage="TOKEN_OPEN";Need(OpenProcessToken(process,0x0008,out token),"TOKEN_OPEN");
   LastTokenStage="APPCONTAINER_FLAG";if(ReadInt(token,29)!=1)return false;
   LastTokenStage="CAPABILITY_COUNT";if(ReadInt(token,30)!=0)return false; // IsAppContainer, capability group count.
   LastTokenStage="SID_MATCH";b=Query(token,31);IntPtr s=Marshal.ReadIntPtr(b);if(s==IntPtr.Zero||new SecurityIdentifier(s).Value!=Sid)return false;Marshal.FreeHGlobal(b);b=IntPtr.Zero;
   LastTokenStage="INTEGRITY";b=Query(token,25);IntPtr integ=Marshal.ReadIntPtr(b);if(integ==IntPtr.Zero)return false;byte cnt=Marshal.ReadByte(GetSidSubAuthorityCount(integ));
   if(cnt==0||Marshal.ReadInt32(GetSidSubAuthority(integ,(uint)(cnt-1)))>4096)return false;Marshal.FreeHGlobal(b);b=IntPtr.Zero;
   if(!LeastPrivilege(token))return false;
   LastTokenStage="CONFORMING";return true;
  } finally {if(b!=IntPtr.Zero)Marshal.FreeHGlobal(b);if(token!=IntPtr.Zero)CloseHandle(token);if(pid!=Pid&&process!=IntPtr.Zero)CloseHandle(process);}
 }
 // Administrator-side readback of exactly the two owned process identities; no other processes inspected.
 public static bool RemoveKnownJunction(string at){
   // Exact one-shot fixture path only; the host checks link tag and target first.
   var m=System.Text.RegularExpressions.Regex.Match(at,@"^[A-Za-z]:\\public-acstd-([a-f0-9]{32})\\allowed\\Packages\\public\.acfixture\.([a-f0-9]{32})\\AC\\Temp\\host-junctions-([a-f0-9]{32})\\(?:parent|child)\\link-[ab]$");
   if(!m.Success||m.Groups[1].Value!=m.Groups[2].Value||m.Groups[1].Value!=m.Groups[3].Value)return false;
   System.IO.FileAttributes a=System.IO.File.GetAttributes(at);
   if((a&System.IO.FileAttributes.ReparsePoint)==0||(a&System.IO.FileAttributes.Directory)==0)return false;
   return RemoveDirectoryW(at);
 }
 public static bool VerifyProcessIdentity(uint pid,string user,string app) {
   IntPtr p=OpenProcess(0x1000,false,pid),t=IntPtr.Zero,b=IntPtr.Zero;
   if(p==IntPtr.Zero)return false;
   try {
    if(!OpenProcessToken(p,0x0008,out t))return false;
    b=Query(t,1);IntPtr s=Marshal.ReadIntPtr(b);if(s==IntPtr.Zero||new SecurityIdentifier(s).Value!=user)return false;Marshal.FreeHGlobal(b);b=IntPtr.Zero;
    bool ac=app.Length!=0;
    if(ReadInt(t,29)!=(ac?1:0)||ReadInt(t,20)!=0)return false;
    if(ac){if(ReadInt(t,30)!=0)return false;b=Query(t,31);s=Marshal.ReadIntPtr(b);if(s==IntPtr.Zero||new SecurityIdentifier(s).Value!=app)return false;Marshal.FreeHGlobal(b);b=IntPtr.Zero;
      b=Query(t,25);s=Marshal.ReadIntPtr(b);if(s==IntPtr.Zero)return false;byte c=Marshal.ReadByte(GetSidSubAuthorityCount(s));if(c==0||Marshal.ReadInt32(GetSidSubAuthority(s,(uint)(c-1)))>4096)return false;Marshal.FreeHGlobal(b);b=IntPtr.Zero;
      bool inside;if(!IsProcessInJob(p,IntPtr.Zero,out inside)||!inside)return false;
    }
    b=Query(t,2);int count=Marshal.ReadInt32(b),off=IntPtr.Size==8?8:4,step=IntPtr.Size==8?16:8;if(count<0||count>4096)return false;
    for(int i=0;i<count;i++){s=Marshal.ReadIntPtr(b,off+i*step);uint attr=(uint)Marshal.ReadInt32(b,off+i*step+IntPtr.Size);if(s!=IntPtr.Zero&&new SecurityIdentifier(s).Value=="S-1-5-32-544"&&(attr&4)!=0)return false;}
    Marshal.FreeHGlobal(b);b=IntPtr.Zero;
    b=Query(t,3);int num=Marshal.ReadInt32(b);if(num<0||num>128)return false;
    for(int i=0;i<num;i++){IntPtr luid=IntPtr.Add(b,4+12*i);uint attrs=(uint)Marshal.ReadInt32(luid,8);if((attrs&2)!=0){uint len=128;StringBuilder name=new StringBuilder(128);if(!LookupPrivilegeNameW(null,luid,name,ref len)||name.ToString()!="SeChangeNotifyPrivilege")return false;}}
    return true;
   }finally{if(b!=IntPtr.Zero)Marshal.FreeHGlobal(b);if(t!=IntPtr.Zero)CloseHandle(t);CloseHandle(p);}
 }
 public uint[] JobIds() {
  const int bytes=4096;IntPtr b=Marshal.AllocHGlobal(bytes);
  try{uint ret;Need(QueryInformationJobObject(job,3,b,bytes,out ret),"JOB_IDS");int assigned=Marshal.ReadInt32(b),n=Marshal.ReadInt32(b,4);Need(n>=0&&n==assigned&&n<=(bytes-8)/IntPtr.Size,"JOB_IDS_COUNT");
   uint[] ids=new uint[n];for(int i=0;i<n;i++)ids[i]=checked((uint)Marshal.ReadIntPtr(b,8+i*IntPtr.Size).ToInt64());return ids;
  }finally{Marshal.FreeHGlobal(b);}
 }
 public void Resume(){Need(assigned&&TokenConforms(Pid)&&JobIds().Length==1&&JobIds()[0]==Pid,"BEFORE_RESUME");Need(ResumeThread(thread)==1,"RESUME");CloseHandle(thread);thread=IntPtr.Zero;}
 public bool Wait(uint ms){return WaitForSingleObject(root,ms)==0;}
 public uint ExitCode(){uint e;Need(GetExitCodeProcess(root,out e),"EXIT");return e;}
 public bool StopJob(){
  if(job==IntPtr.Zero)return true;
  if(assigned){if(JobIds().Length>0)Need(TerminateJobObject(job,92),"JOB_STOP");for(int i=0;i<80;i++){if(JobIds().Length==0)return true;System.Threading.Thread.Sleep(100);}return false;}
  if(root!=IntPtr.Zero){TerminateProcess(root,93);return WaitForSingleObject(root,5000)==0;}return true;
 }
 public bool DeleteProfile(){if(deleted)return true;int hr=DeleteAppContainerProfile(profile);if(hr==0)deleted=true;return deleted;}
 public void Dispose(){try{if(job!=IntPtr.Zero)StopJob();}finally{if(thread!=IntPtr.Zero)CloseHandle(thread);if(root!=IntPtr.Zero)CloseHandle(root);if(job!=IntPtr.Zero)CloseHandle(job);job=thread=root=IntPtr.Zero;
  ClosePrivateDesktop();if(profileSid!=IntPtr.Zero){FreeSid(profileSid);profileSid=IntPtr.Zero;}if(!deleted)DeleteProfile();}}
}
