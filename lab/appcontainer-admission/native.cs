// Public, synthetic-only Windows native admission helper. No project material.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
public sealed class PublicAcFixture : IDisposable {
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
 [DllImport("advapi32.dll",SetLastError=true,ExactSpelling=true)] static extern bool CreateRestrictedToken(IntPtr existing,uint flags,uint disableCount,ref SA disable,uint deleteCount,IntPtr delete,uint restrictCount,IntPtr restrict,out IntPtr token);
 [DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern bool CreateProcessAsUserW(IntPtr token,string app,StringBuilder cmd,IntPtr pa,IntPtr ta,bool inherit,uint flags,IntPtr env,string cwd,ref SIX si,out PI pi);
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
 IntPtr profileSid,job,root,thread; string profile; bool assigned,launched,deleted;
 public string Sid {get;private set;}
 public uint Pid {get;private set;}
 public string LastTokenStage {get;private set;}
 public string LastPrivilegeClass {get;private set;}
 public bool RestrictedCallerVerified {get;private set;}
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
 IntPtr RestrictedCaller() {
  IntPtr original=IntPtr.Zero,restricted=IntPtr.Zero,sidMem=IntPtr.Zero;
  try {
   // Current runner account only. Disable maximum privileges and convert Administrators to deny-only.
   Need(OpenProcessToken(GetCurrentProcess(),0x008B,out original),"CALLER_TOKEN_OPEN");
   SecurityIdentifier admin=new SecurityIdentifier("S-1-5-32-544");byte[] bytes=new byte[admin.BinaryLength];admin.GetBinaryForm(bytes,0);
   sidMem=Marshal.AllocHGlobal(bytes.Length);Marshal.Copy(bytes,0,sidMem,bytes.Length);
   SA disable=new SA{Sid=sidMem,Attributes=0};
   Need(CreateRestrictedToken(original,1,1,ref disable,0,IntPtr.Zero,0,IntPtr.Zero,out restricted),"RESTRICT_CALLER");
   if(!LeastPrivilege(restricted))throw new InvalidOperationException("RESTRICTED_CALLER_NONCONFORMING");
   RestrictedCallerVerified=true;
   IntPtr transfer=restricted;restricted=IntPtr.Zero;return transfer;
  } finally{if(sidMem!=IntPtr.Zero)Marshal.FreeHGlobal(sidMem);if(original!=IntPtr.Zero)CloseHandle(original);if(restricted!=IntPtr.Zero)CloseHandle(restricted);}
 }
 public void Launch(string exe,string probe,string cwd,string[] arguments,string[] entries) {
  if(launched||deleted)throw new InvalidOperationException("LAUNCH_ONCE");
  if(!System.IO.Path.IsPathRooted(exe)||!System.IO.Path.IsPathRooted(probe)||!System.IO.Path.IsPathRooted(cwd))throw new ArgumentException("PATH");
  // Only controller-constructed literal args, no quotes/newlines; paths quoted here.
  StringBuilder cmd=new StringBuilder("\""+exe+"\" --preserve-symlinks --preserve-symlinks-main \""+probe+"\"");
  foreach(string a in arguments){if(a.IndexOfAny(new char[]{'"','\r','\n','\0'})>=0||a.EndsWith("\\"))throw new ArgumentException("ARG");cmd.Append(" \"").Append(a).Append("\"");}
  Array.Sort(entries,StringComparer.OrdinalIgnoreCase);
  foreach(string e in entries){if(e.IndexOf('\0')>=0||e.IndexOf('=')<=0)throw new ArgumentException("ENV");}
  IntPtr env=Marshal.StringToHGlobalUni(String.Join("\0",entries)+"\0\0");
  IntPtr size=IntPtr.Zero,list=IntPtr.Zero,sc=IntPtr.Zero,jobSettings=IntPtr.Zero,restricted=IntPtr.Zero;bool init=false;
  try {
   job=CreateJobObjectW(IntPtr.Zero,null);Need(job!=IntPtr.Zero,"JOB_CREATE");
   JOBX x=new JOBX();x.BasicLimitInformation.LimitFlags=0x2000; // KILL_ON_JOB_CLOSE, no breakaway flags.
   int z=Marshal.SizeOf(typeof(JOBX));jobSettings=Marshal.AllocHGlobal(z);Marshal.StructureToPtr(x,jobSettings,false);
   Need(SetInformationJobObject(job,9,jobSettings,(uint)z),"JOB_LIMIT");
   uint ret;Need(QueryInformationJobObject(job,9,jobSettings,(uint)z,out ret),"JOB_LIMIT_READ");
   JOBX actual=(JOBX)Marshal.PtrToStructure(jobSettings,typeof(JOBX));Need(actual.BasicLimitInformation.LimitFlags==0x2000,"JOB_LIMIT_MATCH");
   InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref size);Need(size.ToInt64()>0&&size.ToInt64()<65536,"ATTR_SIZE");
   list=Marshal.AllocHGlobal(size);Need(InitializeProcThreadAttributeList(list,1,0,ref size),"ATTR_INIT");init=true;
   SC caps=new SC{Sid=profileSid,Caps=IntPtr.Zero,Count=0,Reserved=0};int capSize=Marshal.SizeOf(typeof(SC));
   sc=Marshal.AllocHGlobal(capSize);Marshal.StructureToPtr(caps,sc,false);
   Need(UpdateProcThreadAttribute(list,0,new UIntPtr(0x00020009),sc,new IntPtr(capSize),IntPtr.Zero,IntPtr.Zero),"ATTR_CAPS");
   SIX si=new SIX();si.Startup.cb=(uint)Marshal.SizeOf(typeof(SIX));si.Attributes=list;
   restricted=RestrictedCaller();
   PI pi;Need(CreateProcessAsUserW(restricted,exe,cmd,IntPtr.Zero,IntPtr.Zero,false,0x08080404,env,cwd,ref si,out pi),"CREATE_SUSPENDED_RESTRICTED");
   root=pi.Process;thread=pi.Thread;Pid=pi.Pid;launched=true;
   if(!AssignProcessToJobObject(job,root)){TerminateProcess(root,91);throw new InvalidOperationException("JOB_ASSIGN");}
   assigned=true;
  } finally {if(restricted!=IntPtr.Zero)CloseHandle(restricted);if(init)DeleteProcThreadAttributeList(list);if(list!=IntPtr.Zero)Marshal.FreeHGlobal(list);if(sc!=IntPtr.Zero)Marshal.FreeHGlobal(sc);if(jobSettings!=IntPtr.Zero)Marshal.FreeHGlobal(jobSettings);Marshal.FreeHGlobal(env);}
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
  if(profileSid!=IntPtr.Zero){FreeSid(profileSid);profileSid=IntPtr.Zero;}if(!deleted)DeleteProfile();}}
}
