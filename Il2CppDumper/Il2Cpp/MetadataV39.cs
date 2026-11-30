using System;
using System.Linq;

namespace Il2CppDumper
{
    // Unity 6 (metadata v39) writes table descriptors as (offset, byteSize,
    // elementCount) triples and narrows several index fields. The widths are
    // inferred from the counts in the file, so this path reads every table with
    // explicit widths instead of the Version-attribute struct reflection path.
    public sealed partial class Metadata
    {
        private struct Section39
        {
            public uint offset;
            public int size;
            public int count;
        }

        private int typeIndexSize39 = 4;
        private int typeDefinitionIndexSize39 = 4;
        private int genericContainerIndexSize39 = 4;
        private int parameterIndexSize39 = 4;
        private int methodIndexSize39 = 4;
        private int fieldIndexSize39 = 4;

        private static int GetIndexSize39(int count)
        {
            if (count <= byte.MaxValue)
            {
                return 1;
            }
            if (count <= ushort.MaxValue)
            {
                return 2;
            }
            return 4;
        }

        private int ReadIndex39(int size)
        {
            switch (size)
            {
                case 1:
                {
                    var value = ReadByte();
                    return value == byte.MaxValue ? -1 : value;
                }
                case 2:
                {
                    var value = ReadUInt16();
                    return value == ushort.MaxValue ? -1 : value;
                }
                default:
                    return ReadInt32();
            }
        }

        private void ReadMetadataV39()
        {
            // Position is just after sanity + version.
            var stringLiterals39 = ReadSection39();
            var stringLiteralData39 = ReadSection39();
            var strings39 = ReadSection39();
            var events39 = ReadSection39();
            var properties39 = ReadSection39();
            var methods39 = ReadSection39();
            var parameterDefaultValues39 = ReadSection39();
            var fieldDefaultValues39 = ReadSection39();
            var defaultValueData39 = ReadSection39();
            var fieldMarshaledSizes39 = ReadSection39();
            var parameters39 = ReadSection39();
            var fields39 = ReadSection39();
            var genericParameters39 = ReadSection39();
            var genericParameterConstraints39 = ReadSection39();
            var genericContainers39 = ReadSection39();
            var nestedTypes39 = ReadSection39();
            var interfaces39 = ReadSection39();
            var vtableMethods39 = ReadSection39();
            var interfaceOffsets39 = ReadSection39();
            var typeDefinitions39 = ReadSection39();
            var images39 = ReadSection39();
            var assemblies39 = ReadSection39();
            var fieldRefs39 = ReadSection39();
            var referencedAssemblies39 = ReadSection39();
            var attributeData39 = ReadSection39();
            var attributeDataRanges39 = ReadSection39();
            var unresolvedCallTypes39 = ReadSection39();
            var unresolvedCallRanges39 = ReadSection39();
            var winRtTypeNames39 = ReadSection39();
            var winRtStrings39 = ReadSection39();
            var exportedTypes39 = ReadSection39();

            // Keep the legacy header fields populated: the rest of the dumper
            // (strings, default values, custom attributes) still uses them.
            header = new Il2CppGlobalMetadataHeader
            {
                sanity = 0xFAB11BAF,
                version = 39,
                stringLiteralOffset = stringLiterals39.offset,
                stringLiteralSize = stringLiterals39.size,
                stringLiteralDataOffset = stringLiteralData39.offset,
                stringLiteralDataSize = stringLiteralData39.size,
                stringOffset = strings39.offset,
                stringSize = strings39.size,
                eventsOffset = events39.offset,
                eventsSize = events39.size,
                propertiesOffset = properties39.offset,
                propertiesSize = properties39.size,
                methodsOffset = methods39.offset,
                methodsSize = methods39.size,
                parameterDefaultValuesOffset = parameterDefaultValues39.offset,
                parameterDefaultValuesSize = parameterDefaultValues39.size,
                fieldDefaultValuesOffset = fieldDefaultValues39.offset,
                fieldDefaultValuesSize = fieldDefaultValues39.size,
                fieldAndParameterDefaultValueDataOffset = defaultValueData39.offset,
                fieldAndParameterDefaultValueDataSize = defaultValueData39.size,
                fieldMarshaledSizesOffset = (int)fieldMarshaledSizes39.offset,
                fieldMarshaledSizesSize = fieldMarshaledSizes39.size,
                parametersOffset = parameters39.offset,
                parametersSize = parameters39.size,
                fieldsOffset = fields39.offset,
                fieldsSize = fields39.size,
                genericParametersOffset = genericParameters39.offset,
                genericParametersSize = genericParameters39.size,
                genericParameterConstraintsOffset = genericParameterConstraints39.offset,
                genericParameterConstraintsSize = genericParameterConstraints39.size,
                genericContainersOffset = genericContainers39.offset,
                genericContainersSize = genericContainers39.size,
                nestedTypesOffset = nestedTypes39.offset,
                nestedTypesSize = nestedTypes39.size,
                interfacesOffset = interfaces39.offset,
                interfacesSize = interfaces39.size,
                vtableMethodsOffset = vtableMethods39.offset,
                vtableMethodsSize = vtableMethods39.size,
                interfaceOffsetsOffset = (int)interfaceOffsets39.offset,
                interfaceOffsetsSize = interfaceOffsets39.size,
                typeDefinitionsOffset = typeDefinitions39.offset,
                typeDefinitionsSize = typeDefinitions39.size,
                imagesOffset = images39.offset,
                imagesSize = images39.size,
                assembliesOffset = assemblies39.offset,
                assembliesSize = assemblies39.size,
                fieldRefsOffset = fieldRefs39.offset,
                fieldRefsSize = fieldRefs39.size,
                referencedAssembliesOffset = (int)referencedAssemblies39.offset,
                referencedAssembliesSize = referencedAssemblies39.size,
                attributeDataOffset = attributeData39.offset,
                attributeDataSize = attributeData39.size,
                attributeDataRangeOffset = attributeDataRanges39.offset,
                attributeDataRangeSize = attributeDataRanges39.size,
                unresolvedVirtualCallParameterTypesOffset = (int)unresolvedCallTypes39.offset,
                unresolvedVirtualCallParameterTypesSize = unresolvedCallTypes39.size,
                unresolvedVirtualCallParameterRangesOffset = (int)unresolvedCallRanges39.offset,
                unresolvedVirtualCallParameterRangesSize = unresolvedCallRanges39.size,
                windowsRuntimeTypeNamesOffset = (int)winRtTypeNames39.offset,
                windowsRuntimeTypeNamesSize = winRtTypeNames39.size,
                windowsRuntimeStringsOffset = (int)winRtStrings39.offset,
                windowsRuntimeStringsSize = winRtStrings39.size,
                exportedTypeDefinitionsOffset = (int)exportedTypes39.offset,
                exportedTypeDefinitionsSize = exportedTypes39.size
            };

            typeDefinitionIndexSize39 = GetIndexSize39(typeDefinitions39.count);
            genericContainerIndexSize39 = GetIndexSize39(genericContainers39.count);
            var interfacePairSize = interfaceOffsets39.count > 0
                ? interfaceOffsets39.size / interfaceOffsets39.count
                : 8;
            typeIndexSize39 = interfacePairSize switch
            {
                8 => 4,
                6 => 2,
                5 => 1,
                _ => 4
            };
            parameterIndexSize39 = GetIndexSize39(parameters39.count);
            methodIndexSize39 = GetIndexSize39(methods39.count);
            fieldIndexSize39 = GetIndexSize39(fields39.count);

            imageDefs = ReadImagesV39(images39);
            assemblyDefs = ReadAssembliesV39(assemblies39);
            typeDefs = ReadTypesV39(typeDefinitions39);
            methodDefs = ReadMethodsV39(methods39);
            parameterDefs = ReadParametersV39(parameters39);
            fieldDefs = ReadFieldsV39(fields39);

            var fieldDefaultValues = ReadFieldDefaultsV39(fieldDefaultValues39);
            var parameterDefaultValues = ReadParameterDefaultsV39(parameterDefaultValues39);
            fieldDefaultValuesDic = fieldDefaultValues.GroupBy(x => x.fieldIndex).ToDictionary(g => g.Key, g => g.First());
            parameterDefaultValuesDic = parameterDefaultValues.GroupBy(x => x.parameterIndex).ToDictionary(g => g.Key, g => g.First());

            propertyDefs = ReadPropertiesV39(properties39);
            eventDefs = ReadEventsV39(events39);
            genericContainers = ReadGenericContainersV39(genericContainers39);
            genericParameters = ReadGenericParametersV39(genericParameters39);
            fieldRefs = ReadFieldRefsV39(fieldRefs39);

            interfaceIndices = ReadIndexArray39(interfaces39, typeIndexSize39);
            nestedTypeIndices = ReadIndexArray39(nestedTypes39, 4);
            constraintIndices = ReadIndexArray39(genericParameterConstraints39, typeIndexSize39);
            vtableMethods = ReadUInt32Array39(vtableMethods39);

            stringLiterals = ReadStringLiteralsV39(stringLiterals39);

            attributeDataRanges = ReadClassArray<Il2CppCustomAttributeDataRange>(
                attributeDataRanges39.offset, attributeDataRanges39.count);

            attributeTypeRangesDic = new System.Collections.Generic.Dictionary<Il2CppImageDefinition, System.Collections.Generic.Dictionary<uint, int>>();
            foreach (var imageDef in imageDefs)
            {
                var dic = new System.Collections.Generic.Dictionary<uint, int>();
                attributeTypeRangesDic[imageDef] = dic;
                var end = imageDef.customAttributeStart + (int)imageDef.customAttributeCount;
                for (var i = imageDef.customAttributeStart; i < end; i++)
                {
                    if (i < 0 || i >= attributeDataRanges.Length)
                    {
                        continue;
                    }
                    var token = attributeDataRanges[i].token;
                    if (!dic.ContainsKey(token))
                    {
                        dic.Add(token, i);
                    }
                }
            }

            // v39 has no elementTypeIndex column. The runtime derives an enum's
            // underlying type from its value__ field, so do the same here.
            foreach (var typeDef in typeDefs)
            {
                if (!typeDef.IsEnum)
                {
                    continue;
                }
                typeDef.elementTypeIndex = -1;
                var end = typeDef.fieldStart + typeDef.field_count;
                for (var i = typeDef.fieldStart; i < end && i >= 0 && i < fieldDefs.Length; i++)
                {
                    if (GetStringFromIndex(fieldDefs[i].nameIndex) == "value__")
                    {
                        typeDef.elementTypeIndex = fieldDefs[i].typeIndex;
                        break;
                    }
                }
            }
        }

        private Section39 ReadSection39()
        {
            return new Section39
            {
                offset = ReadUInt32(),
                size = ReadInt32(),
                count = ReadInt32()
            };
        }

        private int[] ReadIndexArray39(Section39 section, int indexSize)
        {
            Position = section.offset;
            var result = new int[section.count];
            for (var i = 0; i < result.Length; i++)
            {
                result[i] = ReadIndex39(indexSize);
            }
            return result;
        }

        private uint[] ReadUInt32Array39(Section39 section)
        {
            Position = section.offset;
            var result = new uint[section.count];
            for (var i = 0; i < result.Length; i++)
            {
                result[i] = ReadUInt32();
            }
            return result;
        }

        private Il2CppImageDefinition[] ReadImagesV39(Section39 section)
        {
            Position = section.offset;
            var result = new Il2CppImageDefinition[section.count];
            for (var i = 0; i < result.Length; i++)
            {
                result[i] = new Il2CppImageDefinition
                {
                    nameIndex = ReadUInt32(),
                    assemblyIndex = ReadInt32(),
                    typeStart = ReadIndex39(typeDefinitionIndexSize39),
                    typeCount = ReadUInt32(),
                    exportedTypeStart = ReadIndex39(typeDefinitionIndexSize39),
                    exportedTypeCount = ReadUInt32(),
                    entryPointIndex = ReadIndex39(methodIndexSize39),
                    token = ReadUInt32(),
                    customAttributeStart = ReadInt32(),
                    customAttributeCount = (uint)ReadInt32()
                };
            }
            return result;
        }

        private Il2CppAssemblyDefinition[] ReadAssembliesV39(Section39 section)
        {
            Position = section.offset;
            var result = new Il2CppAssemblyDefinition[section.count];
            for (var i = 0; i < result.Length; i++)
            {
                var assembly = new Il2CppAssemblyDefinition
                {
                    imageIndex = ReadInt32(),
                    token = ReadUInt32(),
                    unknownV39 = ReadInt32(),
                    referencedAssemblyStart = ReadInt32(),
                    referencedAssemblyCount = ReadInt32()
                };
                assembly.aname = ReadClass<Il2CppAssemblyNameDefinition>();
                result[i] = assembly;
            }
            return result;
        }

        private Il2CppTypeDefinition[] ReadTypesV39(Section39 section)
        {
            Position = section.offset;
            var result = new Il2CppTypeDefinition[section.count];
            for (var i = 0; i < result.Length; i++)
            {
                var type = new Il2CppTypeDefinition
                {
                    nameIndex = ReadUInt32(),
                    namespaceIndex = ReadUInt32(),
                    byvalTypeIndex = ReadIndex39(typeIndexSize39),
                    declaringTypeIndex = ReadIndex39(typeIndexSize39),
                    parentIndex = ReadIndex39(typeIndexSize39),
                    genericContainerIndex = ReadIndex39(genericContainerIndexSize39),
                    flags = ReadUInt32(),
                    fieldStart = ReadIndex39(fieldIndexSize39),
                    methodStart = ReadIndex39(methodIndexSize39),
                    eventStart = ReadIndex39(methodIndexSize39),
                    propertyStart = ReadIndex39(methodIndexSize39),
                    nestedTypesStart = ReadIndex39(4),
                    interfacesStart = ReadIndex39(4),
                    vtableStart = ReadInt32(),
                    interfaceOffsetsStart = ReadIndex39(4),
                    method_count = ReadUInt16(),
                    property_count = ReadUInt16(),
                    field_count = ReadUInt16(),
                    event_count = ReadUInt16(),
                    nested_type_count = ReadUInt16(),
                    vtable_count = ReadUInt16(),
                    interfaces_count = ReadUInt16(),
                    interface_offsets_count = ReadUInt16(),
                    bitfield = ReadUInt32(),
                    token = ReadUInt32()
                };
                result[i] = type;
            }
            return result;
        }

        private Il2CppMethodDefinition[] ReadMethodsV39(Section39 section)
        {
            Position = section.offset;
            var result = new Il2CppMethodDefinition[section.count];
            for (var i = 0; i < result.Length; i++)
            {
                result[i] = new Il2CppMethodDefinition
                {
                    nameIndex = ReadUInt32(),
                    declaringType = ReadIndex39(typeDefinitionIndexSize39),
                    returnType = ReadIndex39(typeIndexSize39),
                    returnParameterToken = ReadInt32(),
                    parameterStart = ReadIndex39(parameterIndexSize39),
                    genericContainerIndex = ReadIndex39(genericContainerIndexSize39),
                    token = ReadUInt32(),
                    flags = ReadUInt16(),
                    iflags = ReadUInt16(),
                    slot = ReadUInt16(),
                    parameterCount = ReadUInt16()
                };
            }
            return result;
        }

        private Il2CppParameterDefinition[] ReadParametersV39(Section39 section)
        {
            Position = section.offset;
            var result = new Il2CppParameterDefinition[section.count];
            for (var i = 0; i < result.Length; i++)
            {
                result[i] = new Il2CppParameterDefinition
                {
                    nameIndex = ReadUInt32(),
                    token = ReadUInt32(),
                    typeIndex = ReadIndex39(typeIndexSize39)
                };
            }
            return result;
        }

        private Il2CppFieldDefinition[] ReadFieldsV39(Section39 section)
        {
            Position = section.offset;
            var result = new Il2CppFieldDefinition[section.count];
            for (var i = 0; i < result.Length; i++)
            {
                result[i] = new Il2CppFieldDefinition
                {
                    nameIndex = ReadUInt32(),
                    typeIndex = ReadIndex39(typeIndexSize39),
                    token = ReadUInt32()
                };
            }
            return result;
        }

        private Il2CppFieldDefaultValue[] ReadFieldDefaultsV39(Section39 section)
        {
            Position = section.offset;
            var result = new Il2CppFieldDefaultValue[section.count];
            for (var i = 0; i < result.Length; i++)
            {
                result[i] = new Il2CppFieldDefaultValue
                {
                    fieldIndex = ReadIndex39(fieldIndexSize39),
                    typeIndex = ReadIndex39(typeIndexSize39),
                    dataIndex = ReadInt32()
                };
            }
            return result;
        }

        private Il2CppParameterDefaultValue[] ReadParameterDefaultsV39(Section39 section)
        {
            Position = section.offset;
            var result = new Il2CppParameterDefaultValue[section.count];
            for (var i = 0; i < result.Length; i++)
            {
                result[i] = new Il2CppParameterDefaultValue
                {
                    parameterIndex = ReadIndex39(parameterIndexSize39),
                    typeIndex = ReadIndex39(typeIndexSize39),
                    dataIndex = ReadInt32()
                };
            }
            return result;
        }

        private Il2CppPropertyDefinition[] ReadPropertiesV39(Section39 section)
        {
            Position = section.offset;
            var result = new Il2CppPropertyDefinition[section.count];
            for (var i = 0; i < result.Length; i++)
            {
                result[i] = new Il2CppPropertyDefinition
                {
                    nameIndex = ReadUInt32(),
                    get = ReadIndex39(methodIndexSize39),
                    set = ReadIndex39(methodIndexSize39),
                    attrs = ReadUInt32(),
                    token = ReadUInt32()
                };
            }
            return result;
        }

        private Il2CppEventDefinition[] ReadEventsV39(Section39 section)
        {
            Position = section.offset;
            var result = new Il2CppEventDefinition[section.count];
            for (var i = 0; i < result.Length; i++)
            {
                result[i] = new Il2CppEventDefinition
                {
                    nameIndex = ReadUInt32(),
                    typeIndex = ReadIndex39(typeIndexSize39),
                    add = ReadIndex39(methodIndexSize39),
                    remove = ReadIndex39(methodIndexSize39),
                    raise = ReadIndex39(methodIndexSize39),
                    token = ReadUInt32()
                };
            }
            return result;
        }

        private Il2CppGenericContainer[] ReadGenericContainersV39(Section39 section)
        {
            Position = section.offset;
            var result = new Il2CppGenericContainer[section.count];
            for (var i = 0; i < result.Length; i++)
            {
                result[i] = new Il2CppGenericContainer
                {
                    ownerIndex = ReadInt32(),
                    type_argc = ReadInt32(),
                    is_method = ReadInt32(),
                    genericParameterStart = ReadIndex39(4)
                };
            }
            return result;
        }

        private Il2CppGenericParameter[] ReadGenericParametersV39(Section39 section)
        {
            Position = section.offset;
            var result = new Il2CppGenericParameter[section.count];
            for (var i = 0; i < result.Length; i++)
            {
                result[i] = new Il2CppGenericParameter
                {
                    ownerIndex = ReadIndex39(genericContainerIndexSize39),
                    nameIndex = ReadUInt32(),
                    constraintsStart = ReadInt16(),
                    constraintsCount = ReadInt16(),
                    num = ReadUInt16(),
                    flags = ReadUInt16()
                };
            }
            return result;
        }

        private Il2CppFieldRef[] ReadFieldRefsV39(Section39 section)
        {
            Position = section.offset;
            var result = new Il2CppFieldRef[section.count];
            for (var i = 0; i < result.Length; i++)
            {
                result[i] = new Il2CppFieldRef
                {
                    typeIndex = ReadIndex39(typeIndexSize39),
                    fieldIndex = ReadIndex39(fieldIndexSize39)
                };
            }
            return result;
        }

        private Il2CppStringLiteral[] ReadStringLiteralsV39(Section39 section)
        {
            Position = section.offset;
            var literals = new Il2CppStringLiteral[section.count];
            for (var i = 0; i < literals.Length; i++)
            {
                literals[i] = new Il2CppStringLiteral { dataIndex = ReadInt32() };
            }
            // The table is sentinel-terminated: the last entry only bounds the
            // previous one and is not a real string literal.
            for (var i = 0; i < literals.Length - 1; i++)
            {
                var length = literals[i + 1].dataIndex - literals[i].dataIndex;
                literals[i].length = length < 0 ? 0 : (uint)length;
            }
            Array.Resize(ref literals, Math.Max(0, literals.Length - 1));
            return literals;
        }
    }
}
