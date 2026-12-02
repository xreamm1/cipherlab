import test from 'node:test';
import assert from 'node:assert/strict';
import {identifyCodeLanguage,autoDetect,transform} from '../engine.js';
const rust=`use std::{cell::RefCell, marker::PhantomPinned, pin::Pin, ptr::NonNull, rc::Rc};
struct Nightmare<'a, T: 'a>(T, Option<NonNull<T>>, std::marker::PhantomData<&'a T>, PhantomPinned);
fn abyss<'a, F: for<'b> Fn(&'b mut &'a i32) -> &'b i32 + 'static>(f: F) {
    let mut r = &42;
}
fn main() { let mut b = Box::pin(Nightmare(42, None, Default::default(), PhantomPinned)); }`;
for(const [language,input] of [
  ['Rust',rust],['Rust','fn main() { println!("hello"); }'],
  ['Python','import sys\ndef greet(name):\n    print(name)'],
  ['JavaScript','const greet = (name) => { console.log(name); };'],
  ['TypeScript','interface User { name: string; }\nconst user: User = {name: "A"};'],
  ['Go','package main\nfunc main() { fmt.Println("hello") }'],
  ['Java','public class Main { public static void main(String[] args) { System.out.println("hi"); } }'],
  ['C#','using System; namespace Demo { public class Main { void Run() { Console.WriteLine("hi"); } } }'],
  ['C++','#include <iostream>\nint main() { std::cout << "hi"; }'],
  ['C','#include <stdio.h>\nint main() { printf("hi"); }'],
  ['PHP','<?php $name = "hi"; echo $name;'],
  ['HTML','<!doctype html><html><body><p>Hello</p></body></html>'],
  ['CSS','.card { color: red; display: flex; }'],
  ['SQL','SELECT name FROM users WHERE id = 1;'],
  ['Bash','#!/bin/bash\necho "$HOME"'],
  ['JSON','{"hello": [1,2,3]}']
])test('recognizes '+language,()=>assert.equal(identifyCodeLanguage(input),language));
test('ordinary text, isolated keywords and ciphertext stay unclassified',()=>{
  for(const s of ['Привет мир','Hello world','Rust','fn','class','Select flowers from garden','76-469-7-6-b-77-e-79','aGVsbG8=',''])assert.equal(identifyCodeLanguage(s),null,s);
});
test('open Rust is preserved and does not undergo brute force',async()=>{
  const results=await autoDetect(rust);assert.equal(results[0].value,rust);assert.equal(results[0].language,'Rust');assert.equal(results[0].alreadyPlain,true);assert.deepEqual(results[0].chain,[]);
});
test('Rust is recognized after removing encoding layers',async()=>{
  const input=await transform('Base64',await transform('Hex',rust));const results=await autoDetect(input);
  assert.equal(results[0].value,rust);assert.equal(results[0].language,'Rust');assert.deepEqual(results[0].chain,['Base64','Hex']);
});
