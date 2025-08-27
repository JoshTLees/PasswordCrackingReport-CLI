using System;
using System.Collections.Concurrent;
using System.IO;
using CommandLine;
using Microsoft.VisualBasic;

namespace PasswordCrackingReport
{
    class Options
    {
        [Option('n', "ntds", Required = true, HelpText = "Raw NTDS file")]
        public string? NTDS { get; set; }

        [Option('b', "broken_hashes", Required = true, HelpText = "Broken hashes from the NTDS file")]
        public string? BrokenHashes { get; set; }

        [Option('u', "user_info", Required = true, HelpText = "AD User info document")]
        public string? UserInfoCSV { get; set; }

    }

    class Program
    {
        static void Main(string[] args)
        {
            Console.WriteLine("[+] Starting Password Cracking Report CLI tool");

            Parser.Default.ParseArguments<Options>(args)
                .WithParsed(opts => RunOptions(opts))
                .WithNotParsed(errs => HandleErrors(errs));
        }

        static void RunOptions(Options opts)
        {
            if (!File.Exists(opts.NTDS))
            {
                Console.WriteLine($"Error: File '{opts.NTDS}' does not exist.");
                return;
            }

            if (!File.Exists(opts.BrokenHashes))
            {
                Console.WriteLine($"Error: File '{opts.BrokenHashes}' does not exist.");
                return;
            }

            if (!File.Exists(opts.UserInfoCSV))
            {
                Console.WriteLine($"Error: File '{opts.UserInfoCSV}' does not exist.");
                return;
            }


            Console.WriteLine($"[+] Processing files");
            PasswordHashProcessing hashProcessingObj = new PasswordHashProcessing(opts.NTDS, opts.BrokenHashes);
            List<UserData> combinedData = hashProcessingObj.CombineHashes();

            List<string> passwords = new List<string>();
            foreach (UserData data in combinedData)
            {
                if (!string.IsNullOrEmpty(data.Password))
                {
                    passwords.Add(data.Password);
                }

                data.ObfuscatePassword();
                data.IsAccountEnabledAndAdmin(opts.UserInfoCSV);
                data.ViewData();
            }
            int duplicateCount = PasswordHashProcessing.DuplicateCounter(passwords);


            


        }

        static void HandleErrors(object errs)
        {
            Console.WriteLine("Error parsing command line arguments.");
        }
    }
}
